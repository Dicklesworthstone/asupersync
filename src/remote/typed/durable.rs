//! Typed JSON computations backed by the existing authenticated durable journal.

use super::{
    RequestSchema, ResponseSchema, TypedRemoteComputation, TypedRemoteError, TypedRemoteHandler,
    TypedRemoteLimits, TypedRemoteOutcome,
};
use crate::cx::{ChildRegionSpec, Cx};
use crate::distributed::remote_owned::{RemotePriority, RemoteServiceAdmission};
use crate::remote::durable::{
    DurableRemoteComputation, DurableRemoteError, DurableRemoteJournal, DurableRemoteLimits,
};
use crate::remote::{RemoteComputationRegistry, RemoteOutcome};
use crate::security::AuthKey;
use std::fs::File;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

/// Provisioning, registration, or explicit recovery failure for a durable typed computation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TypedDurableRemoteError {
    /// The typed codec, marker configuration, or recovery result was refused.
    #[error(transparent)]
    Codec(#[from] TypedRemoteError),
    /// The journal identity, storage, ownership, registration, or recovery was refused.
    #[error(transparent)]
    Durable(#[from] DurableRemoteError),
}

impl DurableRemoteJournal {
    /// Create a journal with the exact schemas used by typed JSON registration.
    ///
    /// The authenticated identity includes the versioned request/response
    /// envelopes and both decoded schemas. Using the raw input/output types with
    /// [Self::create] produces a different journal identity and cannot substitute
    /// for this constructor. The supplied file and key retain the same ownership,
    /// locking, synchronization and durable-publication contract as [Self::create].
    ///
    /// The application version must identify the handler's effect semantics and
    /// any codec-policy changes that invalidate retained results. Journal input
    /// limits count the complete typed envelope. Journal outcome limits count the
    /// serialized [RemoteOutcome], including its byte-array encoding; they are
    /// independent of [TypedRemoteLimits] and are never silently increased.
    ///
    /// This performs synchronous file I/O. Provision before serving requests or
    /// through an explicitly owned blocking operation.
    pub fn create_typed_json<C: TypedRemoteComputation>(
        file: File,
        application_version: [u8; 32],
        journal_key: AuthKey,
        limits: DurableRemoteLimits,
    ) -> Result<Self, DurableRemoteError> {
        Self::create::<RequestSchema<C>, ResponseSchema<C>>(
            file,
            C::NAME,
            application_version,
            journal_key,
            limits,
        )
    }

    /// Authenticate and reopen a typed journal with exactly the original identity.
    ///
    /// This preserves [Self::open]'s replay, file ownership and uncertain-tail
    /// behavior. The marker name, both codec-wrapped schemas, application version,
    /// key and immutable journal limits must match the provisioned journal.
    /// No application input is decoded and no handler is executed during reopen.
    pub fn open_typed_json<C: TypedRemoteComputation>(
        file: File,
        application_version: [u8; 32],
        journal_key: AuthKey,
        limits: DurableRemoteLimits,
    ) -> Result<Self, DurableRemoteError> {
        Self::open::<RequestSchema<C>, ResponseSchema<C>>(
            file,
            C::NAME,
            application_version,
            journal_key,
            limits,
        )
    }
}

#[derive(Clone)]
struct ExecutionAdmission {
    admission: RemoteServiceAdmission,
    child: ChildRegionSpec,
    wait: Option<(Duration, RemotePriority)>,
}

impl DurableRemoteComputation {
    /// Register a typed JSON handler with restart-durable idempotency.
    ///
    /// The marker name and versioned codec schemas must match the journal before
    /// the registry is changed. Use [DurableRemoteJournal::create_typed_json] or
    /// [DurableRemoteJournal::open_typed_json] to provision that identity.
    ///
    /// A synced reservation precedes decoding and execution. An exact replay
    /// returns the saved terminal without deserializing input or invoking the
    /// handler again; conflicting bytes under the same authenticated peer/key
    /// remain a durable conflict. Journal concurrency and byte limits still
    /// apply, independently of the typed envelope limits.
    ///
    /// Unlike non-durable typed registration, a codec refusal becomes an explicit
    /// retained [RemoteOutcome::Failed] terminal. The failure is replayed exactly
    /// like an application failure. This includes response-encoding failures
    /// after the application ran and does not imply that its effects rolled back.
    /// Persistence failure, cancellation before terminal commit, or abandonment
    /// after reservation can still leave an in-doubt fence. Existing recovery
    /// rules and the client's conservative retry policy remain unchanged.
    ///
    /// This variant uses the existing service's task ownership. Use
    /// [Self::register_typed_json_with_admission] when descendant/finalizer drain
    /// must participate in the outcome persisted by this adapter.
    pub fn register_typed_json<C, F, Fut>(
        self: &Arc<Self>,
        registry: &mut RemoteComputationRegistry,
        limits: TypedRemoteLimits,
        handler: F,
    ) -> Result<(), TypedDurableRemoteError>
    where
        C: TypedRemoteComputation,
        F: Fn(Cx, C::Input) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = TypedRemoteOutcome<C::Output>> + Send + 'static,
    {
        self.register_typed_json_policy::<C, F, Fut>(registry, limits, None, handler)
    }

    /// Register durable typed execution with immediate inbound admission.
    ///
    /// A new durable reservation encloses admission, typed decoding, application
    /// execution and child-region drain. Only the final outcome after that drain
    /// is persisted: a successful body cannot become a saved success while its
    /// descendants later fail. Exact journal replays bypass execution admission,
    /// including a closed admission budget, and run no application callbacks.
    ///
    /// Admission uses the authenticated invocation peer and charges the original
    /// envelope bytes before decoding. Its quota remains owned through subtree
    /// cleanup. A first-time admission refusal is a retained failed terminal;
    /// closure or refusal does not erase the preceding durable reservation.
    /// Journal concurrency and storage limits bound requests before this inner
    /// admission stage, and should be provisioned alongside its active limits.
    pub fn register_typed_json_with_admission<C, F, Fut>(
        self: &Arc<Self>,
        registry: &mut RemoteComputationRegistry,
        admission: &RemoteServiceAdmission,
        child: ChildRegionSpec,
        limits: TypedRemoteLimits,
        handler: F,
    ) -> Result<(), TypedDurableRemoteError>
    where
        C: TypedRemoteComputation,
        F: Fn(Cx, C::Input) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = TypedRemoteOutcome<C::Output>> + Send + 'static,
    {
        self.register_typed_json_policy::<C, F, Fut>(
            registry,
            limits,
            Some(ExecutionAdmission {
                admission: admission.clone(),
                child,
                wait: None,
            }),
            handler,
        )
    }

    /// Register durable typed execution with bounded, cancellation-aware waiting.
    ///
    /// Requires an explicitly queued admission budget, a positive wait interval
    /// and a runtime timer. Waiting retains the durable invocation slot and
    /// original bytes without decoding them or creating an application task.
    /// Queue refusal/expiry may be durably retained; cancellation or drop before
    /// terminal persistence may leave an in-doubt fence.
    ///
    /// All ownership, replay and post-drain persistence rules are those of
    /// [Self::register_typed_json_with_admission]. The default durable concurrency
    /// is one; [Self::with_concurrency_limit] enables bounded independent calls
    /// where a shared admission queue should arbitrate multiple requests.
    #[allow(clippy::too_many_arguments)]
    pub fn register_typed_json_waiting<C, F, Fut>(
        self: &Arc<Self>,
        registry: &mut RemoteComputationRegistry,
        admission: &RemoteServiceAdmission,
        child: ChildRegionSpec,
        wait_timeout: Duration,
        limits: TypedRemoteLimits,
        handler: F,
    ) -> Result<(), TypedDurableRemoteError>
    where
        C: TypedRemoteComputation,
        F: Fn(Cx, C::Input) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = TypedRemoteOutcome<C::Output>> + Send + 'static,
    {
        self.register_typed_json_waiting_with_priority::<C, F, Fut>(
            registry,
            admission,
            child,
            wait_timeout,
            RemotePriority::Normal,
            limits,
            handler,
        )
    }

    /// Register queued durable typed execution with an operator-selected priority.
    ///
    /// The priority is fixed at registration and shares the same active/queued
    /// budgets and drain path. Non-normal classes require a priority-enabled
    /// admission budget; the request cannot select or elevate its class.
    /// Otherwise the contract is [Self::register_typed_json_waiting].
    #[allow(clippy::too_many_arguments)]
    pub fn register_typed_json_waiting_with_priority<C, F, Fut>(
        self: &Arc<Self>,
        registry: &mut RemoteComputationRegistry,
        admission: &RemoteServiceAdmission,
        child: ChildRegionSpec,
        wait_timeout: Duration,
        priority: RemotePriority,
        limits: TypedRemoteLimits,
        handler: F,
    ) -> Result<(), TypedDurableRemoteError>
    where
        C: TypedRemoteComputation,
        F: Fn(Cx, C::Input) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = TypedRemoteOutcome<C::Output>> + Send + 'static,
    {
        self.register_typed_json_policy::<C, F, Fut>(
            registry,
            limits,
            Some(ExecutionAdmission {
                admission: admission.clone(),
                child,
                wait: Some((wait_timeout, priority)),
            }),
            handler,
        )
    }

    fn register_typed_json_policy<C, F, Fut>(
        self: &Arc<Self>,
        registry: &mut RemoteComputationRegistry,
        limits: TypedRemoteLimits,
        admission: Option<ExecutionAdmission>,
        handler: F,
    ) -> Result<(), TypedDurableRemoteError>
    where
        C: TypedRemoteComputation,
        F: Fn(Cx, C::Input) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = TypedRemoteOutcome<C::Output>> + Send + 'static,
    {
        let typed = TypedRemoteHandler::<C, F>::new(limits, handler)?;
        self.validate_registration::<RequestSchema<C>, ResponseSchema<C>>(C::NAME)?;
        let handler = Arc::new(move |cx, invocation| typed.clone().call(cx, invocation));
        // The durable adapter MUST be outside execution admission. Its terminal
        // append follows dispatch_registered's descendant/finalizer close, and
        // a journal replay never reaches this application closure.
        self.register::<RequestSchema<C>, ResponseSchema<C>, _, _>(
            registry,
            move |cx, invocation| {
                let handler = Arc::clone(&handler);
                let admission = admission.clone();
                async move {
                    let result = match admission {
                        Some(policy) => {
                            policy
                                .admission
                                .dispatch_registered(
                                    cx,
                                    invocation,
                                    policy.child,
                                    policy.wait,
                                    handler,
                                )
                                .await
                        }
                        None => handler(cx, invocation).await,
                    };
                    result.unwrap_or_else(|error| {
                        RemoteOutcome::Failed(format!(
                            "typed durable remote execution refused: {error}"
                        ))
                    })
                }
            },
        )?;
        Ok(())
    }
}

mod recovery;
pub use recovery::TypedRemoteRecoveryRequest;

#[cfg(test)]
mod tests;
