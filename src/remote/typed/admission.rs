//! Typed JSON computations behind authenticated-peer execution admission.

use super::{
    RequestSchema, ResponseSchema, TypedRemoteComputation, TypedRemoteError,
    TypedRemoteHandler, TypedRemoteLimits, TypedRemoteOutcome,
};
use crate::cx::{ChildRegionSpec, Cx};
use crate::distributed::remote_owned::{RemotePriority, RemoteServiceAdmission};
use crate::remote::RemoteComputationRegistry;
use std::future::Future;
use std::time::Duration;

impl RemoteServiceAdmission {
    /// Register a typed computation with immediate execution admission.
    ///
    /// This uses the same versioned schemas and codec as
    /// [`RemoteComputationRegistry::register_typed_json`]. Admission charges
    /// the complete encoded request envelope to the authenticated session peer
    /// before application deserialization or the handler can run.
    ///
    /// The codec and handler run under the admitted child `Cx`. Capacity stays
    /// charged through descendant and finalizer drain, including cancellation or
    /// a dropped dispatch waiter. Existing listener frame/idempotency limits
    /// still apply; `limits` bounds codec buffers, not arbitrary user allocations.
    /// Refusal and lifecycle semantics are those of [`Self::register`].
    pub fn register_typed_json<C, F, Fut>(
        &self,
        registry: &mut RemoteComputationRegistry,
        limits: TypedRemoteLimits,
        child: ChildRegionSpec,
        handler: F,
    ) -> Result<(), TypedRemoteError>
    where
        C: TypedRemoteComputation,
        F: Fn(Cx, C::Input) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = TypedRemoteOutcome<C::Output>> + Send + 'static,
    {
        let handler = TypedRemoteHandler::<C, F>::new(limits, handler)?;
        self.register::<RequestSchema<C>, ResponseSchema<C>, _, _>(
            registry,
            C::NAME,
            child,
            move |cx, invocation| handler.clone().call(cx, invocation),
        )?;
        Ok(())
    }

    /// Register a typed computation with bounded, cancellation-aware waiting.
    ///
    /// Requires an explicitly queued admission domain, a positive wait timeout
    /// and a context timer, as with [`Self::register_waiting`]. A queued request
    /// retains its original encoded-byte charge without invoking its custom
    /// deserializer or handler. Admission then uses the same child ownership,
    /// typed schema validation and codec bounds as [`Self::register_typed_json`].
    ///
    /// Waiting cannot extend the session's original lease or deadline.
    /// Cancellation, disconnect/drop, closure and timeout remove queued work.
    /// V2/V3 idempotency may retain an admission refusal as an ordinary failed
    /// outcome; this registration does not introduce automatic retries.
    pub fn register_typed_json_waiting<C, F, Fut>(
        &self,
        registry: &mut RemoteComputationRegistry,
        limits: TypedRemoteLimits,
        child: ChildRegionSpec,
        wait_timeout: Duration,
        handler: F,
    ) -> Result<(), TypedRemoteError>
    where
        C: TypedRemoteComputation,
        F: Fn(Cx, C::Input) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = TypedRemoteOutcome<C::Output>> + Send + 'static,
    {
        let handler = TypedRemoteHandler::<C, F>::new(limits, handler)?;
        self.register_waiting::<RequestSchema<C>, ResponseSchema<C>, _, _>(
            registry,
            C::NAME,
            child,
            wait_timeout,
            move |cx, invocation| handler.clone().call(cx, invocation),
        )?;
        Ok(())
    }

    /// Register a typed computation with an operator-selected application priority.
    ///
    /// Uses [`Self::register_waiting_with_priority`] before typed decoding.
    /// The class is fixed at registration and is never selected by untrusted
    /// request metadata. Non-normal classes require a prioritized domain.
    ///
    /// All classes share the same active and queued peer/byte quotas, retain
    /// admission through child drain, and use the same negotiated typed schemas.
    /// Priority affects queued selection only; cancellation and lease controls
    /// retain their existing independent handling.
    pub fn register_typed_json_waiting_with_priority<C, F, Fut>(
        &self,
        registry: &mut RemoteComputationRegistry,
        limits: TypedRemoteLimits,
        child: ChildRegionSpec,
        wait_timeout: Duration,
        priority: RemotePriority,
        handler: F,
    ) -> Result<(), TypedRemoteError>
    where
        C: TypedRemoteComputation,
        F: Fn(Cx, C::Input) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = TypedRemoteOutcome<C::Output>> + Send + 'static,
    {
        let handler = TypedRemoteHandler::<C, F>::new(limits, handler)?;
        self.register_waiting_with_priority::<RequestSchema<C>, ResponseSchema<C>, _, _>(
            registry,
            C::NAME,
            child,
            wait_timeout,
            priority,
            move |cx, invocation| handler.clone().call(cx, invocation),
        )?;
        Ok(())
    }
}
