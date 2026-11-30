//! Local operator recovery of retained transport execution rejections.
//!
//! This control-plane capability never deletes a key or authorizes execution.
//! An application first establishes the durable terminal result independently,
//! then replaces only the exact retained refusal it inspected.

use super::{
    NodeId, RemoteComputationInvocation, RemoteComputationServiceError,
    RemoteComputationServiceHandle, RemoteOutcome, RemoteServiceIdempotency,
    RemoteServicePeerIdempotency, RemoteServiceRejectionRecoveryMetadata,
    RemoteServiceSessionEvent, RemoteServiceWireResponse, SpawnRequest,
    encode_remote_service_frame,
};
use crate::types::Time;
use std::fmt;
use std::sync::{Arc, Weak};

/// One retained execution rejection that a local operator may reconcile.
///
/// Obtain this through
/// [RemoteComputationServiceHandle::prepare_rejection_recovery]. The ticket
/// identifies one cache generation, authenticated peer, key, computation and
/// exact input. It grants no permission to execute the original handler and is
/// not evidence that an uncertain external effect completed or rolled back.
///
/// Before [Self::complete], independently fence or drain the original external
/// operation and establish its actual terminal result from authoritative
/// application state. For a durable computation, persist reconciliation first
/// through `DurableRemoteComputation::reconcile` using a clone of
/// [Self::invocation]. Never accept the outcome from an untrusted wire assertion.
///
/// The ticket owns neither a task nor a reservation. Dropping it leaves the
/// rejection unchanged. It does not keep the service's peer cache alive, extend
/// retention, or prevent another operator from resolving the same rejection.
#[must_use = "publish an independently established outcome or drop the ticket without changing the cache"]
pub struct RemoteServiceRejectionRecovery {
    state: Weak<RemoteServiceIdempotency>,
    invocation: RemoteComputationInvocation,
    metadata: RemoteServiceRejectionRecoveryMetadata,
    diagnostic: String,
    expires_at: Time,
}

impl fmt::Debug for RemoteServiceRejectionRecovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteServiceRejectionRecovery")
            .field("peer_node", self.invocation.peer_node())
            .field("idempotency_key", &self.invocation.request().idempotency_key)
            .field("computation", &self.invocation.request().computation)
            .field("input_bytes", &self.invocation.request().input.len())
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl RemoteComputationServiceHandle {
    /// Inspect an exact retained execution rejection for local reconciliation.
    ///
    /// This is an operator control-plane action, not a wire command or an
    /// automatic retry policy. The peer must be the transport-authenticated
    /// identity owning the cached key, and computation/input bytes must match
    /// exactly. Caller-supplied `origin_node` is never an identity source.
    ///
    /// Returns `None` for an absent, expired, conflicting, actively owned or
    /// normally completed entry, released service state, or a refusal that
    /// has no retained publication boundary. No key is inserted, evicted,
    /// unlocked or refreshed. A captured ticket can become stale immediately.
    ///
    /// The returned invocation restores the cached canonical task ID and
    /// authenticated peer as its origin node. Its remaining origin-region,
    /// origin-task, lease and budget fields are the operator's supplied context,
    /// not a reconstruction of the original request's metadata. Only the
    /// peer/key/computation/exact-input tuple is recovery identity.
    #[must_use]
    pub fn prepare_rejection_recovery(
        &self,
        peer: &NodeId,
        request: &SpawnRequest,
    ) -> Option<RemoteServiceRejectionRecovery> {
        self.idempotency
            .upgrade()?
            .prepare_rejection_recovery(peer, request)
    }
}

impl RemoteServiceIdempotency {
    fn prepare_rejection_recovery(
        self: &Arc<Self>,
        peer: &NodeId,
        request: &SpawnRequest,
    ) -> Option<RemoteServiceRejectionRecovery> {
        let (canonical_task_id, metadata, diagnostic, expires_at) = {
            let inner = self.inner.lock();
            let peer_state = inner.peers.get(peer)?;
            let record = peer_state.store.entries.get(&request.idempotency_key)?;
            let rejection = peer_state
                .execution_rejections
                .get(&request.idempotency_key)?;
            if peer_state.reservations.contains_key(&request.idempotency_key)
                || record.request.computation != request.computation
                || record.request.input != request.input
                || record.remote_task_id != rejection.canonical_task_id
                || record.expires_at != Some(rejection.expires_at)
                || !matches!(
                    &record.outcome,
                    Some(RemoteOutcome::Failed(message)) if message == &rejection.diagnostic
                )
            {
                return None;
            }
            (
                record.remote_task_id,
                rejection.recovery.clone()?,
                rejection.diagnostic.clone(),
                rejection.expires_at,
            )
        };
        let mut request = request.clone();
        request.remote_task_id = canonical_task_id;
        request.origin_node = peer.clone();
        let ticket = RemoteServiceRejectionRecovery {
            state: Arc::downgrade(self),
            invocation: RemoteComputationInvocation {
                peer_node: peer.clone(),
                request,
            },
            metadata,
            diagnostic,
            expires_at,
        };
        // Timer providers are application code. Sample the original source
        // outside the cache lock, then recheck the captured generation.
        let now = ticket.now();
        let retained = {
            let inner = self.inner.lock();
            inner
                .peers
                .get(peer)
                .is_some_and(|peer_state| ticket.matches(peer_state, now))
        };
        retained.then_some(ticket)
    }
}

impl RemoteServiceRejectionRecovery {
    /// Authenticated recovery identity plus caller-selected nonidentity context.
    ///
    /// Clone this invocation for an explicit durable reconciliation operation.
    /// The canonical task ID and authenticated origin node are restored from
    /// the cache; the caller-selected remaining metadata is documented on
    /// [RemoteComputationServiceHandle::prepare_rejection_recovery].
    #[must_use]
    pub const fn invocation(&self) -> &RemoteComputationInvocation {
        &self.invocation
    }

    /// Replace this exact retained refusal with an established terminal outcome.
    ///
    /// Returns `Ok(true)` only when the same unexpired rejection generation is
    /// replaced. `Ok(false)` means it was already resolved, expired, replaced,
    /// or the service state was released. Errors mean the supplied outcome does
    /// not fit or round-trip through the original exchange's strict wire codec.
    /// Every refusal leaves the existing record unchanged.
    ///
    /// Encoding is bounded by the original frame limit and session-envelope
    /// policy. It reserves room for the widest task correlation ID, so a later
    /// retry's task ID cannot make this recovered outcome too large. The clock
    /// is the original service timer (or explicit wall source), never the
    /// polling caller's ambient context. Both are checked outside the cache lock.
    ///
    /// This consumes the ticket, retains the original canonical ID, input and
    /// expiry, and changes no protocol, automatic retry policy or durable state.
    /// It invokes no resolver or handler. In particular, expiry still permits
    /// ordinary later admission under the listener's existing retention policy.
    pub fn complete(
        self,
        outcome: RemoteOutcome,
    ) -> Result<bool, RemoteComputationServiceError> {
        let Some(state) = self.state.upgrade() else {
            return Ok(false);
        };
        let now = self.now();
        let retained = {
            let inner = state.inner.lock();
            inner
                .peers
                .get(self.invocation.peer_node())
                .is_some_and(|peer_state| self.matches(peer_state, now))
        };
        if !retained {
            return Ok(false);
        }

        let outcome = self.validate_outcome(outcome)?;
        // Validation can take time. Re-sample immediately before publication
        // and recheck identity, expiry and exclusive ownership under the lock.
        let now = self.now();
        let mut inner = state.inner.lock();
        let Some(peer_state) = inner.peers.get_mut(self.invocation.peer_node()) else {
            return Ok(false);
        };
        if !self.matches(peer_state, now) {
            return Ok(false);
        }
        let key = self.invocation.request().idempotency_key;
        let Some(record) = peer_state.store.entries.get_mut(&key) else {
            return Ok(false);
        };
        record.outcome = Some(outcome);
        let retired = peer_state.execution_rejections.remove(&key);
        // Both deadlines were equal and remain unchanged, so the existing
        // expiry-index row and maintenance wakeup remain exactly correct.
        drop(inner);
        // A retained timer can own user clock/waker destructors.
        drop(retired);
        Ok(true)
    }

    fn now(&self) -> Time {
        self.metadata.clock.as_ref().map_or_else(
            crate::time::raw_wall_now,
            crate::time::TimerDriverHandle::now,
        )
    }

    fn matches(&self, peer_state: &RemoteServicePeerIdempotency, now: Time) -> bool {
        let request = self.invocation.request();
        let key = &request.idempotency_key;
        let Some(record) = peer_state.store.entries.get(key) else {
            return false;
        };
        let Some(rejection) = peer_state.execution_rejections.get(key) else {
            return false;
        };
        let Some(metadata) = &rejection.recovery else {
            return false;
        };
        now < self.expires_at
            && record.expires_at == Some(self.expires_at)
            && rejection.expires_at == self.expires_at
            && !peer_state.reservations.contains_key(key)
            && record.remote_task_id == request.remote_task_id
            && rejection.canonical_task_id == request.remote_task_id
            && record.request.computation == request.computation
            && record.request.input == request.input
            && rejection.diagnostic == self.diagnostic
            && matches!(
                &record.outcome,
                Some(RemoteOutcome::Failed(message)) if message == &self.diagnostic
            )
            && Arc::ptr_eq(&metadata.generation, &self.metadata.generation)
    }

    fn validate_outcome(
        &self,
        outcome: RemoteOutcome,
    ) -> Result<RemoteOutcome, RemoteComputationServiceError> {
        let response = RemoteServiceWireResponse::Outcome {
            remote_task_id: u64::MAX,
            outcome: outcome.into(),
        };
        if self.metadata.session_envelope {
            let event = RemoteServiceSessionEvent::Terminal { response };
            let encoded = encode_remote_service_frame(&event, self.metadata.max_frame_bytes)?;
            let decoded: RemoteServiceSessionEvent = serde_json::from_slice(&encoded)
                .map_err(RemoteComputationServiceError::Serialization)?;
            match decoded {
                RemoteServiceSessionEvent::Terminal {
                    response: RemoteServiceWireResponse::Outcome { outcome, .. },
                } => Ok(outcome.into()),
                _ => unreachable!("an encoded terminal outcome retains its wire variant"),
            }
        } else {
            let encoded = encode_remote_service_frame(&response, self.metadata.max_frame_bytes)?;
            let decoded: RemoteServiceWireResponse = serde_json::from_slice(&encoded)
                .map_err(RemoteComputationServiceError::Serialization)?;
            match decoded {
                RemoteServiceWireResponse::Outcome { outcome, .. } => Ok(outcome.into()),
                RemoteServiceWireResponse::Rejected { .. } => {
                    unreachable!("an encoded outcome retains its wire variant")
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
