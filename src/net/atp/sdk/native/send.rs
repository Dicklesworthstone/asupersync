//! Scope-owned file and directory sends with independent terminal evidence.
//!
//! The native transport decides the outcome. Its returned result is retained
//! before runtime completion classification, so a late task cancellation cannot
//! erase an already verified peer receipt (asupersync-bi2462.53/.54).

use super::{NativeSendProgress, NativeTransferClient, NativeTransferError};
use crate::cx::{Cx, Scope};
use crate::net::atp::transport_common::FilterSet;
use crate::net::atp::transport_quic::SendReport;
use crate::runtime::{JoinError, TaskHandle};
use crate::types::{CancelReason, Policy};
use parking_lot::Mutex;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

type SendOutcome = Result<SendReport, NativeTransferError>;

/// Independent worker retirement and the actual completed transport result.
///
/// A late cancellation may reject the worker's return after it obtained the
/// peer's verified receipt. In that case `join` remains cancelled and `outcome`
/// still contains the successful report. Inspect both before another attempt;
/// cancellation does not undo remote publication.
#[derive(Debug)]
#[must_use = "inspect both worker retirement and any retained transfer outcome"]
pub struct NativeSendTerminal {
    /// Canonical worker retirement, including runtime cancellation or panic.
    pub join: Result<(), JoinError>,
    /// The actual result returned by the native send, when it returned one.
    ///
    /// `None` means cancellation, admission refusal, panic or forced retirement
    /// prevented a transport result. It is not proof that the peer committed
    /// nothing. A transport error may also follow remote publication; this
    /// field neither reconstructs a lost receipt nor retries the transfer.
    pub outcome: Option<Result<SendReport, NativeTransferError>>,
}

#[derive(Debug, Default)]
struct SendState {
    progress: Option<NativeSendProgress>,
    outcome: Option<SendOutcome>,
}

/// One scope-owned send with a bounded progress snapshot and retained outcome.
///
/// Progress is observational: a complete byte counter does not establish peer
/// verification or commitment. `finish` waits for the canonical worker join,
/// including retirement, and retains that result for repeated inspection.
/// There is one latest progress snapshot, no event queue or observer task.
///
/// Dropping an unfinished operation requests cancellation. Its owning region
/// still drains the worker; drop does not wait or promise remote rollback.
/// Keep this operation until `finish` or `cancel_and_wait` returns when the
/// actual outcome matters. Existing `NativeSendTask` APIs remain unchanged.
#[derive(Debug)]
#[must_use = "finish or cancel_and_wait the send and inspect its retained outcome"]
pub struct NativeSendOperation {
    worker: TaskHandle<()>,
    state: Arc<Mutex<SendState>>,
    terminal: Option<NativeSendTerminal>,
}

impl NativeTransferClient {
    /// Start a file or directory send whose result survives late cancellation.
    ///
    /// The child owns its source path and uses this client's native transport
    /// options. Admission is reserved before enqueueing, as for
    /// [`Self::spawn_send_path`]. The returned operation preserves both the
    /// canonical task result and any actual transport outcome independently.
    ///
    /// # Errors
    /// Preserves [`Self::spawn_send_path`]'s TLS, capacity and immediate spawn
    /// errors. Deferred admission, source and network failures are observed
    /// through the operation's terminal result.
    pub fn open_send_path<P: Policy>(
        &self,
        cx: &Cx,
        scope: &Scope<'_, P>,
        remote: SocketAddr,
        source: impl Into<PathBuf>,
    ) -> Result<NativeSendOperation, NativeTransferError> {
        self.open_send_path_filtered(cx, scope, remote, source, FilterSet::new())
    }

    /// [`Self::open_send_path`] with an owned, per-transfer source selection.
    ///
    /// Uses the ordered rules and subtree pruning of
    /// [`Self::send_path_filtered`]. The worker owns the selection, and neither
    /// source discovery nor network work starts outside that child.
    ///
    /// # Errors
    /// Preserves [`Self::open_send_path`]'s admission and spawn errors. An
    /// excluded explicit file is a source failure in the retained outcome.
    pub fn open_send_path_filtered<P: Policy>(
        &self,
        cx: &Cx,
        scope: &Scope<'_, P>,
        remote: SocketAddr,
        source: impl Into<PathBuf>,
        filter: FilterSet,
    ) -> Result<NativeSendOperation, NativeTransferError> {
        let admission = self.admit_sender()?;
        let source = source.into();
        NativeSendOperation::spawn_worker(cx, scope, move |child, state| async move {
            Self::send_admitted_with_progress(
                &child,
                remote,
                &source,
                &filter,
                admission,
                |progress| state.lock().progress = Some(progress),
            )
            .await
        })
    }
}

impl NativeSendOperation {
    fn spawn_worker<P, F, Fut>(
        cx: &Cx,
        scope: &Scope<'_, P>,
        send: F,
    ) -> Result<Self, NativeTransferError>
    where
        P: Policy,
        F: FnOnce(Cx, Arc<Mutex<SendState>>) -> Fut + Send + 'static,
        Fut: Future<Output = SendOutcome> + Send + 'static,
    {
        let state = Arc::new(Mutex::new(SendState::default()));
        let worker_state = Arc::clone(&state);
        let worker = cx
            .spawn_in(scope, move |child| {
                let future: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
                    // A task cancelled before this first poll still runs its
                    // wrapper so captured admission can retire. Do not start
                    // the transport or invent an outcome for that unstarted send.
                    // Keep pre-start cancellation as the canonical join result.
                    if child.is_cancel_requested() {
                        return;
                    }
                    let outcome = send(child, Arc::clone(&worker_state)).await;
                    // Preserve the native result before runtime classification.
                    // A cancelled join cannot discard an already-known receipt.
                    worker_state.lock().outcome = Some(outcome);
                });
                future
            })
            .map_err(NativeTransferError::Spawn)?;
        Ok(Self {
            worker,
            state,
            terminal: None,
        })
    }

    /// Read the latest native reliable-stream byte observation without consuming it.
    ///
    /// No snapshot means the stream has not reported progress; the RaptorQ
    /// DATAGRAM fallback also produces no byte observations. This remains
    /// available after completion, independently of the terminal outcome.
    #[must_use]
    pub fn progress(&self) -> Option<NativeSendProgress> {
        self.state.lock().progress
    }

    /// Inspect terminal evidence, collecting a ready canonical join without waiting.
    ///
    /// A pending worker returns `None`, even if byte progress reached its total.
    /// Repeated calls retain the same join and transport outcome.
    #[must_use]
    pub fn terminal(&mut self) -> Option<&NativeSendTerminal> {
        if self.terminal.is_none() {
            match self.worker.try_join() {
                Ok(None) => {}
                Ok(Some(())) => self.settle(Ok(())),
                Err(error) => self.settle(Err(error)),
            }
        }
        self.terminal.as_ref()
    }

    /// Await worker retirement and retain both the join and native send result.
    ///
    /// Dropping this wait does not abort the worker or consume its outcome.
    /// A later call resumes the same join; repeated calls return the retained
    /// terminal evidence. No retry is automatic.
    pub async fn finish(&mut self) -> &NativeSendTerminal {
        poll_fn(|ctx| self.poll_terminal(ctx)).await;
        self.terminal.as_ref().expect("joined native send")
    }

    /// Request cancellation and await canonical retirement without losing a receipt.
    ///
    /// An already-terminal operation is unchanged. A late cancellation may
    /// coexist with a successful peer receipt; neither a join error nor a
    /// transport error proves rollback. Cancellation is cooperative and cannot
    /// interrupt a filesystem operation or task poll that never returns.
    pub async fn cancel_and_wait(&mut self, reason: CancelReason) -> &NativeSendTerminal {
        if self.terminal().is_none() {
            self.worker.abort_with_reason(reason);
        }
        poll_fn(|ctx| self.poll_terminal(ctx)).await;
        self.terminal.as_ref().expect("joined native send")
    }

    fn settle(&mut self, join: Result<(), JoinError>) {
        let outcome = self.state.lock().outcome.take();
        self.terminal = Some(NativeSendTerminal { join, outcome });
    }

    fn poll_terminal(&mut self, ctx: &mut Context<'_>) -> Poll<()> {
        if self.terminal.is_some() {
            return Poll::Ready(());
        }
        match self.worker.poll_join(ctx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(join) => {
                self.settle(join);
                Poll::Ready(())
            }
        }
    }
}

impl Drop for NativeSendOperation {
    fn drop(&mut self) {
        if self.terminal.is_none() && !self.worker.is_finished() {
            self.worker
                .abort_with_reason(CancelReason::user("native send operation dropped"));
        }
    }
}

#[cfg(test)]
#[path = "send_inline_tests.rs"]
mod tests;
