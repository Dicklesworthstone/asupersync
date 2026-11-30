//! Explicit typed recovery of existing durable fences.

use super::super::{
    Signature, TypedRemoteStage, check_caller, codec_dispatch_error, decode_value, encode_value,
};
use super::{
    DurableRemoteComputation, RequestSchema, ResponseSchema, TypedDurableRemoteError,
    TypedRemoteComputation, TypedRemoteError, TypedRemoteLimits, TypedRemoteOutcome,
};
use crate::cx::Cx;
use crate::remote::{
    IdempotencyKey, NodeId, RemoteComputationInvocation, RemoteComputationRegistry, RemoteError,
    RemoteOutcome,
};
use std::fmt;
use std::future::Future;
use std::sync::Arc;

/// Original input and authenticated identity of an existing pending journal entry.
///
/// Only the reconciliation adapter constructs this value, after the journal has
/// verified the computation, peer, key and exact original encoded input. The
/// fields have no setters, and caller-asserted origin metadata is not an identity
/// source. This value is evidence of a matching pending fence, not evidence that
/// the original external operation completed, failed, or rolled back.
pub struct TypedRemoteRecoveryRequest<C: TypedRemoteComputation> {
    invocation: RemoteComputationInvocation,
    input: C::Input,
}

impl<C: TypedRemoteComputation> fmt::Debug for TypedRemoteRecoveryRequest<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypedRemoteRecoveryRequest")
            .field("computation", &C::NAME)
            .field("peer_node", self.peer_node())
            .field("idempotency_key", &self.idempotency_key())
            .field("input_bytes", &self.encoded_input().len())
            .finish_non_exhaustive()
    }
}

impl<C: TypedRemoteComputation> TypedRemoteRecoveryRequest<C> {
    /// Authenticated logical peer owning the original journal entry.
    #[must_use]
    pub fn peer_node(&self) -> &NodeId {
        self.invocation.peer_node()
    }

    /// Original durable idempotency key, scoped to [Self::peer_node].
    #[must_use]
    pub fn idempotency_key(&self) -> IdempotencyKey {
        self.invocation.request().idempotency_key
    }

    /// Decoded original application input.
    #[must_use]
    pub fn input(&self) -> &C::Input {
        &self.input
    }

    /// Exact request envelope authenticated by the pending journal entry's digest.
    ///
    /// A semantically equivalent re-encoding is not necessarily byte-identical.
    /// These are the supplied bytes that passed the journal's length/digest check.
    #[must_use]
    pub fn encoded_input(&self) -> &[u8] {
        self.invocation.request().input.data()
    }

    /// Consume this request and take the original decoded application input.
    #[must_use]
    pub fn into_input(self) -> C::Input {
        self.input
    }
}

impl DurableRemoteComputation {
    /// Explicitly register a trusted resolver for existing typed durable fences.
    ///
    /// This is an operator-controlled recovery registration, never an automatic
    /// fallback from execution. Serve it through controlled local registry
    /// dispatch or a separately authenticated V1 recovery listener with explicit
    /// computation grants. It uses the same computation name and codec schemas
    /// as ordinary execution, so the two cannot coexist under that name in one
    /// registry. Do not replace ordinary serving with recovery accidentally.
    ///
    /// V2/V3/V4 listeners retain execution rejections independently of this
    /// journal. An unsuccessful recovery attempt can therefore prevent later
    /// dispatch from reaching the resolver. A local operator can capture the
    /// exact refusal with `RemoteComputationServiceHandle::prepare_rejection_recovery`,
    /// call [Self::reconcile_typed_json] with its invocation, and conditionally
    /// publish the established outcome through that ticket. Direct controlled
    /// dispatch and a dedicated authenticated V1 listener remain alternatives.
    /// Never change the idempotency key to work around either fence.
    ///
    /// The requester must use the original authenticated peer, idempotency key
    /// and EXACT encoded typed request bytes. Preserve
    /// [super::super::PreparedTypedRemoteCall::encoded_input] before publication;
    /// serializing an equivalent input again need not reproduce the same bytes.
    /// The ordinary peer authorization boundary remains in force, and one peer
    /// cannot reconcile another peer's entries. No recovered outcome is accepted
    /// from a wire assertion: only this locally configured resolver supplies it.
    ///
    /// The existing journal checks name, exact peer/key/input identity, immutable
    /// schema/application version, trusted clock, writability and outstanding
    /// ownership before custom input deserialization or resolver execution. A
    /// saved terminal replays without either callback. Missing, expired,
    /// conflicting or actively owned entries refuse; recovery creates no new
    /// execution reservation and never calls the original application handler.
    ///
    /// Return [None] while the external effect is unknown. Before returning
    /// [Some] with ANY outcome, independently fence or drain the original external
    /// operation and establish its actual result from authoritative application
    /// state. A failed or cancelled result is also an evidence claim, not a way
    /// to discard uncertainty. This adapter cannot establish that evidence for
    /// the application or atomically commit an unrelated external effect.
    ///
    /// An unknown result, typed decoding/encoding error, or context cancellation
    /// observed before handing a resolved result to persistence leaves the fence
    /// intact. A panicking or abandoned resolver also preserves the fence.
    /// In particular, codec failure is NOT retained as a failed terminal,
    /// and context cancellation is NOT converted into an established cancelled
    /// outcome. A terminal is appended only after a valid supplied result passes
    /// encoding and cancellation checks, using the existing drained blocking
    /// commit boundary. Once that job is claimed it can commit despite later
    /// cancellation, and a successfully persisted result wins. An uncertain write
    /// retains the journal's poison/reopen rules. Successfully reconciled terminals
    /// replay through normal execution
    /// after restart, without re-executing the original work.
    ///
    /// Recovery owns the journal exclusively, including in concurrent execution
    /// mode, through resolver completion and persistence. It runs under the
    /// supplied context and starts no detached resolver task.
    pub fn register_typed_json_reconciliation<C, F, Fut>(
        self: &Arc<Self>,
        registry: &mut RemoteComputationRegistry,
        limits: TypedRemoteLimits,
        resolver: F,
    ) -> Result<(), TypedDurableRemoteError>
    where
        C: TypedRemoteComputation,
        F: Fn(Cx, TypedRemoteRecoveryRequest<C>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<TypedRemoteOutcome<C::Output>>> + Send + 'static,
    {
        let signature = Signature::of::<C>()?;
        self.validate_registration::<RequestSchema<C>, ResponseSchema<C>>(C::NAME)?;
        let owner = Arc::clone(self);
        let resolver = Arc::new(resolver);
        registry
            .register::<RequestSchema<C>, ResponseSchema<C>, _, _>(
                C::NAME,
                move |cx, invocation| {
                    let owner = Arc::clone(&owner);
                    let resolver = Arc::clone(&resolver);
                    async move {
                        owner
                            .reconcile_typed_json_checked::<C, _, _>(
                                &cx,
                                invocation,
                                signature,
                                limits,
                                move |cx, request| resolver(cx, request),
                            )
                            .await
                            .map_err(|error| match error {
                                TypedDurableRemoteError::Codec(error) => {
                                    codec_dispatch_error(error)
                                }
                                TypedDurableRemoteError::Durable(error) => {
                                    RemoteError::TransportError(error.to_string())
                                }
                            })
                    }
                },
            )
            .map_err(TypedRemoteError::from)?;
        Ok(())
    }

    /// Reconcile one authenticated invocation without creating a recovery registry.
    ///
    /// This is an explicit local operator operation with the same journal,
    /// schema, ownership, cancellation and evidence requirements as
    /// [Self::register_typed_json_reconciliation]. It never executes the original
    /// application handler. The invocation must come from an authenticated
    /// registry dispatch or a live listener's rejection-recovery ticket; its
    /// peer, key and exact encoded input still have to match the durable fence.
    ///
    /// Return `None` until authoritative application state establishes the
    /// original external operation's terminal outcome after it has been fenced
    /// or drained. Codec refusal, unknown evidence, observed cancellation, panic
    /// or abandonment before persistence preserve that pending fence. A saved
    /// terminal replays without decoding input or invoking `resolver`.
    ///
    /// The returned [RemoteOutcome] already contains the typed response
    /// envelope, if successful, and has passed the durable persistence boundary.
    /// A native TLS listener's `RemoteServiceRejectionRecovery::complete` can
    /// publish it to the exact retained transport refusal. Publication is a
    /// separate, conditional step: listener expiry, shutdown, another recovery,
    /// or its wire limit can still refuse it without undoing the journal commit.
    /// This method does not clear a transport cache, retry a request, or extend
    /// either layer's retention interval.
    pub async fn reconcile_typed_json<C, F, Fut>(
        self: &Arc<Self>,
        cx: &Cx,
        invocation: RemoteComputationInvocation,
        limits: TypedRemoteLimits,
        resolver: F,
    ) -> Result<RemoteOutcome, TypedDurableRemoteError>
    where
        C: TypedRemoteComputation,
        F: FnOnce(Cx, TypedRemoteRecoveryRequest<C>) -> Fut + Send + 'static,
        Fut: Future<Output = Option<TypedRemoteOutcome<C::Output>>> + Send + 'static,
    {
        let signature = Signature::of::<C>()?;
        self.validate_registration::<RequestSchema<C>, ResponseSchema<C>>(C::NAME)?;
        self.reconcile_typed_json_checked::<C, F, Fut>(
            cx,
            invocation,
            signature,
            limits,
            resolver,
        )
        .await
    }

    // Registration validates once before installing its handler; the direct
    // operator entry validates before acquiring journal ownership. Both paths
    // then share the exact same decode/evidence/encode/commit boundary.
    async fn reconcile_typed_json_checked<C, F, Fut>(
        self: &Arc<Self>,
        cx: &Cx,
        invocation: RemoteComputationInvocation,
        signature: Signature,
        limits: TypedRemoteLimits,
        resolver: F,
    ) -> Result<RemoteOutcome, TypedDurableRemoteError>
    where
        C: TypedRemoteComputation,
        F: FnOnce(Cx, TypedRemoteRecoveryRequest<C>) -> Fut + Send + 'static,
        Fut: Future<Output = Option<TypedRemoteOutcome<C::Output>>> + Send + 'static,
    {
        let result = self
            .reconcile_fallible(cx, invocation, move |cx, invocation| async move {
                check_caller(&cx)?;
                let input = decode_value::<C::Input>(
                    signature,
                    TypedRemoteStage::Request,
                    invocation.request().input.data(),
                    limits,
                )?;
                // A custom deserializer may request cancellation.
                // That is not evidence about the original effect.
                check_caller(&cx)?;
                let request = TypedRemoteRecoveryRequest::<C> { invocation, input };
                let outcome = resolver(cx.clone(), request).await;
                check_caller(&cx)?;
                let Some(outcome) = outcome else {
                    return Ok(None);
                };
                let outcome = match outcome {
                    TypedRemoteOutcome::Success(value) => encode_value(
                        signature,
                        TypedRemoteStage::Response,
                        &value,
                        limits,
                    )
                    .map(RemoteOutcome::Success)?,
                    TypedRemoteOutcome::Failed(message) => RemoteOutcome::Failed(message),
                    TypedRemoteOutcome::Cancelled(reason) => RemoteOutcome::Cancelled(reason),
                    TypedRemoteOutcome::Panicked(message) => RemoteOutcome::Panicked(message),
                };
                // Serialization and value destruction may also cooperate with
                // cancellation before commit.
                check_caller(&cx)?;
                Ok::<_, TypedRemoteError>(Some(outcome))
            })
            .await?;
        result.map_err(TypedDurableRemoteError::Codec)
    }
}
