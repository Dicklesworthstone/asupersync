//! Reserve native buffer capacity before running the application codec.

use super::{
    NativeRemoteReservation, PreparedTypedRemoteCall, Signature, TypedRemoteComputation,
    TypedRemoteError, TypedRemoteHandle, TypedRemoteLimits, TypedRemoteRunError,
    TypedRemoteRunHandle, TypedRemoteRunReport, TypedRemoteStage, encode_value,
};
use crate::cx::Cx;
use crate::distributed::remote_owned::RemoteRunConfig;
use crate::remote::RemoteInput;
use std::fmt;
use std::marker::PhantomData;
use std::time::Duration;

/// A typed request and its single, already charged native reservation.
///
/// Obtain one with [`NativeRemoteReservation::prepare_typed`]. The encoded
/// request cannot be detached from its charge or redirected to another peer.
/// Dropping this value frees the encoded input and returns the reservation.
/// Preparing a call starts no remote work and consumes no task identifier.
#[must_use = "dropping the prepared call returns its native admission credit"]
pub struct ReservedTypedRemoteCall<C: TypedRemoteComputation> {
    // Drop the encoded bytes before returning credit on abandonment.
    call: PreparedTypedRemoteCall<C>,
    reservation: NativeRemoteReservation,
}

impl<C: TypedRemoteComputation> fmt::Debug for ReservedTypedRemoteCall<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReservedTypedRemoteCall")
            .field("call", &self.call)
            .finish_non_exhaustive()
    }
}

// Preserve the explicit task and cancellation source without replacing a
// restricted ambient frame with a more privileged codec or publishing context.
fn effective_owner(cx: &Cx) -> Cx {
    let mut owner = cx.clone();
    if let Some(ambient) = Cx::current() {
        owner.runtime_mask = owner.runtime_mask.intersect(ambient.runtime_mask);
    }
    owner
}

impl NativeRemoteReservation {
    /// Encode a typed request inside a live native reservation.
    ///
    /// Reserve a maximum encoded request length before allocating the JSON
    /// payload. Both the payload and complete envelope are bounded by the
    /// smaller of that length and the codec's request limit. The response
    /// limit is independent. The application's original input and arbitrary
    /// allocations made by custom serializers remain the caller's responsibility.
    ///
    /// Checks the committing context's remote authority, cancellation and
    /// domain closure before running user code, between schema lookup and
    /// serialization, and again before returning. The serializer runs once
    /// under the explicit context with ambient restrictions preserved. The
    /// domain supplies route authority without an attached legacy remote cap.
    ///
    /// Success narrows the expected input length without refunding any of the
    /// conservative native buffer charge. Errors release the reservation.
    /// The ordinary native frame, lease and authority checks still apply at
    /// publication. No dispatched request is retried by this adapter.
    pub fn prepare_typed<C: TypedRemoteComputation>(
        self,
        cx: &Cx,
        input: &C::Input,
        limits: TypedRemoteLimits,
    ) -> Result<ReservedTypedRemoteCall<C>, TypedRemoteError> {
        let owner = effective_owner(cx);
        let _current = owner.clone().set_current_restricted();
        let capacity = self.check_encoding(&owner)?;
        let limits = TypedRemoteLimits::new(
            capacity.min(limits.max_request_bytes()),
            limits.max_response_bytes(),
        );
        if limits.max_request_bytes() == 0 {
            return Err(TypedRemoteError::LimitExceeded {
                stage: TypedRemoteStage::Request,
                limit: 0,
            });
        }
        let signature = Signature::of::<C>()?;
        self.check_encoding(&owner)?;
        let encoded = encode_value(signature, TypedRemoteStage::Request, input, limits);
        self.check_encoding(&owner)?;
        let bytes = encoded?;
        let reservation = self.narrow_input(bytes.len())?;
        Ok(ReservedTypedRemoteCall {
            call: PreparedTypedRemoteCall {
                input: RemoteInput::new(bytes),
                signature,
                limits,
                marker: PhantomData,
            },
            reservation,
        })
    }
}

impl<C: TypedRemoteComputation> ReservedTypedRemoteCall<C> {
    /// Actual encoded request length, including the typed envelope.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.call.encoded_len()
    }

    /// Publish this request once and retain its charge through native driver
    /// retirement and terminal observation, as in [`PreparedTypedRemoteCall::commit`].
    pub fn commit(
        self,
        cx: &Cx,
        lease: Duration,
    ) -> Result<TypedRemoteHandle<C>, TypedRemoteError> {
        let owner = effective_owner(cx);
        self.call.commit(&owner, self.reservation, lease)
    }

    /// Submit through the checked child-region and lease owner. Admission
    /// remains charged through cleanup and consumption of the terminal report.
    /// The execution timeout begins at submission, after encoding.
    pub fn spawn_owned(
        self,
        cx: &Cx,
        lease: Duration,
        config: RemoteRunConfig,
    ) -> Result<TypedRemoteRunHandle<C>, TypedRemoteRunError> {
        let owner = effective_owner(cx);
        self.call
            .spawn_admitted_owned(&owner, self.reservation, lease, config)
    }

    /// Submit on first poll and collect the checked lease and child-close
    /// report. Dropping the unpolled future simply returns capacity. Dropping
    /// after submission requests cancellation through the existing task owner.
    pub async fn run_owned(
        self,
        cx: &Cx,
        lease: Duration,
        config: RemoteRunConfig,
    ) -> Result<TypedRemoteRunReport<C::Output>, TypedRemoteRunError> {
        let mut handle = self.spawn_owned(cx, lease, config)?;
        Ok(handle.join(cx).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_context_keeps_the_explicit_task_and_the_ambient_ceiling() {
        type LocalCaps = crate::cx::cap::CapSet<true, true, true, true, false>;
        let caller = Cx::for_testing();
        let ambient = Cx::for_testing();
        let _guard = ambient.restrict::<LocalCaps>().set_current_restricted();
        let owner = effective_owner(&caller);
        assert!(caller.capabilities().remote);
        assert!(!owner.capabilities().remote);
        owner.cancel_with(crate::types::CancelKind::User, Some("codec cancelled"));
        assert!(caller.is_cancel_requested());
        assert!(!ambient.is_cancel_requested());
    }
}
