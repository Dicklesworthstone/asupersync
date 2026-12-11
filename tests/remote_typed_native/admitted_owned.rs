//! Typed codecs composed with native admission and checked child-region ownership.
use super::*;
use asupersync::distributed::remote_owned::RemoteRunError;
use asupersync::remote::{
    NativeRemoteAdmissionError, NativeRemoteOwnedError, TypedRemoteRunError, TypedRemoteRunHandle,
};

async fn wait_unread<C: TypedRemoteComputation>(cx: &Cx, call: &mut TypedRemoteRunHandle<C>) {
    asupersync::time::timeout(cx.now(), WAIT, async move {
        while !call.is_finished() {
            asupersync::runtime::yield_now().await;
        }
    })
    .await
    .expect("native owner retires without polling its typed result");
}

#[test]
fn reserved_typed_envelopes_keep_one_charge_across_all_publication_modes() {
    native(|cx, runtime| async move {
        let mut fixture = Fixture::new(&cx, runtime).await;
        let node = NodeId::new("worker");
        let prepared = fixture
            .admitted
            .try_reserve(&cx, &node, 1024)
            .unwrap()
            .prepare_typed::<Add>(&cx, &(20, 22), limits())
            .unwrap();
        let exact = prepared.encoded_len();
        assert!(exact > 0 && exact < 1024);
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.admitted.usage().buffer_bytes, CHARGE);
        assert!(fixture.admitted.try_reserve(&cx, &node, 0).is_err());
        let mut handle = prepared.commit(&cx, LEASE).unwrap();
        assert!(matches!(
            handle.join(&cx).await,
            Outcome::Ok(TypedRemoteOutcome::Success(42))
        ));

        let mut owned = fixture
            .admitted
            .reserve(&cx, &node, exact, WAIT)
            .await
            .unwrap()
            .prepare_typed::<Add>(&cx, &(20, 22), limits())
            .unwrap()
            .spawn_owned(&cx, LEASE, owned_config())
            .unwrap();
        wait_unread(&cx, &mut owned).await;
        assert_eq!(fixture.admitted.usage().buffer_bytes, CHARGE);
        let report = owned.join(&cx).await.unwrap();
        assert!(report.is_success());
        assert!(matches!(
            report.task.unwrap().outcome,
            Outcome::Ok(TypedRemoteOutcome::Success(42))
        ));

        // A tighter response limit remains independent of the native request
        // reservation. The server really executes and commits the computation.
        let report = fixture
            .admitted
            .reserve(&cx, &node, 1024, WAIT)
            .await
            .unwrap()
            .prepare_typed::<Add>(&cx, &(6, 7), TypedRemoteLimits::new(1024, 1))
            .unwrap()
            .run_owned(&cx, LEASE, owned_config())
            .await
            .unwrap();
        let reply = report.task.unwrap();
        assert_eq!(reply.settlement, RemoteLeaseSettlement::Committed);
        assert!(matches!(
            reply.outcome,
            Outcome::Err(TypedRemoteError::LimitExceeded {
                stage: TypedRemoteStage::Response,
                limit: 1,
            })
        ));
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 3);
        fixture.finish(&cx).await;
    });
}

#[test]
fn reserved_typed_bounds_and_unpublished_drops_release_all_native_credit() {
    native(|cx, runtime| async move {
        let mut fixture = Fixture::new(&cx, runtime).await;
        let node = NodeId::new("worker");
        let reserve = |size| fixture.admitted.try_reserve(&cx, &node, size).unwrap();
        let prepared = reserve(1024)
            .prepare_typed::<Add>(&cx, &(8, 9), limits())
            .unwrap();
        let short = prepared.encoded_len() - 1;
        drop(prepared);
        assert_eq!(fixture.admitted.usage().buffer_bytes, 0);
        for (capacity, codec) in [(short, 1024), (1024, short)] {
            let error = reserve(capacity)
                .prepare_typed::<Add>(&cx, &(8, 9), TypedRemoteLimits::new(codec, 1024))
                .unwrap_err();
            assert!(matches!(
                error,
                TypedRemoteError::LimitExceeded {
                    stage: TypedRemoteStage::Request,
                    limit,
                } if limit == short
            ));
            assert_eq!(fixture.admitted.usage().in_flight, 0);
        }
        let call = reserve(1024)
            .prepare_typed::<Add>(&cx, &(8, 9), limits())
            .unwrap();
        let pending = call.run_owned(&cx, LEASE, owned_config());
        assert_eq!(fixture.admitted.usage().buffer_bytes, CHARGE);
        drop(pending);
        assert_eq!(fixture.admitted.usage().buffer_bytes, 0);
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
        fixture.finish(&cx).await;
    });
}

// This probe is local to the encoding boundary. It always refuses publication
// by cancelling its caller or closing the domain during serialization.
#[derive(serde::Deserialize)]
#[serde(transparent)]
struct EncodingProbe {
    #[serde(skip)]
    domain: Option<AdmittedNativeRemoteRuntime>,
    drain: bool,
}

impl asupersync::distributed::HasSchema for EncodingProbe {
    fn schema() -> asupersync::distributed::SchemaDescriptor {
        asupersync::distributed::SchemaDescriptor::primitive("local-encoding-probe")
    }
}

impl serde::Serialize for EncodingProbe {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let domain = self
            .domain
            .as_ref()
            .expect("forbidden serializer invocation");
        assert_eq!(domain.usage().buffer_bytes, CHARGE);
        assert_eq!(domain.usage().waiters, 0);
        if self.drain {
            assert!(domain.begin_drain());
        } else {
            Cx::current()
                .unwrap()
                .cancel_with(CancelKind::User, Some("stop encoding"));
        }
        serializer.serialize_bool(self.drain)
    }
}

struct ProbeCall;
impl TypedRemoteComputation for ProbeCall {
    const NAME: &'static str = "local.probe";
    type Input = EncodingProbe;
    type Output = ();
}

#[test]
fn reserved_typed_encoding_rechecks_cancellation_authority_and_closure() {
    native(|cx, runtime| async move {
        let mut fixture = Fixture::new(&cx, runtime).await;
        let node = NodeId::new("worker");
        let reserve = || fixture.admitted.try_reserve(&cx, &node, 1024).unwrap();
        let forbidden = EncodingProbe {
            domain: None,
            drain: false,
        };
        assert!(matches!(
            fixture
                .admitted
                .try_reserve(&cx, &node, 0)
                .unwrap()
                .prepare_typed::<ProbeCall>(&cx, &forbidden, limits()),
            Err(TypedRemoteError::LimitExceeded {
                stage: TypedRemoteStage::Request,
                limit: 0,
            })
        ));
        let denied = reserve();
        {
            type LocalCaps = asupersync::cx::cap::CapSet<true, true, true, true, false>;
            let _guard = cx.restrict::<LocalCaps>().set_current_restricted();
            assert!(matches!(
                denied.prepare_typed::<ProbeCall>(&cx, &forbidden, limits()),
                Err(TypedRemoteError::Admission(
                    NativeRemoteAdmissionError::Remote(RemoteError::NoCapability)
                ))
            ));
        }
        let prepared = reserve()
            .prepare_typed::<Add>(&cx, &(1, 2), limits())
            .unwrap();
        {
            type LocalCaps = asupersync::cx::cap::CapSet<true, true, true, true, false>;
            let _guard = cx.restrict::<LocalCaps>().set_current_restricted();
            assert!(matches!(
                prepared.commit(&cx, LEASE),
                Err(TypedRemoteError::Admission(
                    NativeRemoteAdmissionError::Remote(RemoteError::NoCapability)
                ))
            ));
        }
        let caller = Cx::for_testing();
        let cancel = EncodingProbe {
            domain: Some(fixture.admitted.clone()),
            drain: false,
        };
        assert!(matches!(
            reserve().prepare_typed::<ProbeCall>(&caller, &cancel, limits()),
            Err(TypedRemoteError::Admission(
                NativeRemoteAdmissionError::Cancelled
            ))
        ));
        assert!(caller.is_cancel_requested());
        assert!(!cx.is_cancel_requested());
        assert!(matches!(
            reserve().prepare_typed::<ProbeCall>(&caller, &forbidden, limits()),
            Err(TypedRemoteError::Admission(
                NativeRemoteAdmissionError::Cancelled
            ))
        ));
        let drain = EncodingProbe {
            domain: Some(fixture.admitted.clone()),
            drain: true,
        };
        assert!(matches!(
            reserve().prepare_typed::<ProbeCall>(&cx, &drain, limits()),
            Err(TypedRemoteError::Admission(
                NativeRemoteAdmissionError::Closed
            ))
        ));
        assert_eq!(fixture.admitted.usage().buffer_bytes, 0);
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
        fixture.finish(&cx).await;
    });
}

#[test]
fn typed_admitted_owned_success_retains_unread_credit_and_transfers_decoded_values() {
    native(|cx, runtime| async move {
        let mut fixture = Fixture::new(&cx, runtime).await;
        assert!(
            cx.remote().is_none(),
            "the reservation supplies the route authority"
        );
        let node = NodeId::new("worker");
        let prepared = PreparedTypedRemoteCall::<Add>::encode(&(20, 22), limits()).unwrap();
        let reservation = fixture
            .admitted
            .reserve(&cx, &node, prepared.encoded_len(), WAIT)
            .await
            .unwrap();
        let mut call = prepared
            .spawn_admitted_owned(&cx, reservation, LEASE, owned_config())
            .unwrap();
        wait_unread(&cx, &mut call).await;
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.admitted.usage().in_flight, 1);
        assert_eq!(fixture.admitted.usage().buffer_bytes, CHARGE);

        // A completed but unread typed call still occupies real native quota.
        let mut waiting = Box::pin(fixture.admitted.reserve(&cx, &node, 0, WAIT));
        poll_fn(|task| {
            assert!(waiting.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(fixture.admitted.usage().waiters, 1);
        drop(waiting);
        assert_eq!(fixture.admitted.usage().waiters, 0);

        let report = call.try_join().unwrap().expect("unread terminal report");
        assert!(report.is_success(), "{report:?}");
        assert_ne!(report.close.as_ref().unwrap().region_id, cx.region_id());
        let reply = report.task.as_ref().unwrap();
        assert_eq!(reply.settlement, RemoteLeaseSettlement::Committed);
        assert!(matches!(
            &reply.outcome,
            Outcome::Ok(TypedRemoteOutcome::Success(42))
        ));
        assert!(matches!(
            call.try_join(),
            Err(RemoteRunHandleError::Join(JoinError::PolledAfterCompletion))
        ));

        // Keep the first decoded report alive while reacquiring the only slot:
        // caller-owned typed values must not keep runtime-owned bytes charged.
        let prepared = PreparedTypedRemoteCall::<Add>::encode(&(6, 7), limits()).unwrap();
        let reservation = fixture
            .admitted
            .reserve(&cx, &node, prepared.encoded_len(), WAIT)
            .await
            .unwrap();
        let next = prepared
            .run_admitted_owned(&cx, reservation, LEASE, owned_config())
            .await
            .unwrap();
        assert!(next.is_success());
        assert!(matches!(
            next.task.unwrap().outcome,
            Outcome::Ok(TypedRemoteOutcome::Success(13))
        ));
        assert!(report.is_success());
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 2);
        fixture.finish(&cx).await;
    });
}

#[test]
fn typed_admitted_owned_codec_refusal_preserves_commit_close_and_reusable_capacity() {
    native(|cx, runtime| async move {
        let mut fixture = Fixture::new(&cx, runtime).await;
        let node = NodeId::new("worker");
        let prepared =
            PreparedTypedRemoteCall::<Add>::encode(&(21, 21), TypedRemoteLimits::new(1024, 1))
                .unwrap();
        let reservation = fixture
            .admitted
            .reserve(&cx, &node, prepared.encoded_len(), WAIT)
            .await
            .unwrap();
        let mut call = prepared
            .spawn_admitted_owned(&cx, reservation, LEASE, owned_config())
            .unwrap();
        wait_unread(&cx, &mut call).await;
        assert_eq!(fixture.admitted.usage().buffer_bytes, CHARGE);
        let report = call.join(&cx).await.unwrap();
        assert!(!report.is_success());
        assert!(matches!(report.trigger, RemoteRunTrigger::Finished));
        assert!(report.cancel_error.is_none());
        let close = report.close.unwrap();
        assert!(matches!(close.outcome, Outcome::Ok(())));
        assert!(
            close
                .cleanup_outcome
                .as_ref()
                .is_none_or(|value| matches!(value, Outcome::Ok(())))
        );
        let reply = report.task.unwrap();
        assert_eq!(
            reply.settlement,
            RemoteLeaseSettlement::Committed,
            "typed decoding cannot rewrite acknowledged protocol execution"
        );
        assert!(reply.cancellation.is_none());
        assert!(matches!(
            reply.outcome,
            Outcome::Err(TypedRemoteError::LimitExceeded {
                stage: TypedRemoteStage::Response,
                limit: 1,
            })
        ));

        let prepared = PreparedTypedRemoteCall::<Add>::encode(&(u64::MAX, 0), limits()).unwrap();
        let reservation = fixture
            .admitted
            .reserve(&cx, &node, prepared.encoded_len(), WAIT)
            .await
            .unwrap();
        let failed = prepared
            .run_admitted_owned(&cx, reservation, LEASE, owned_config())
            .await
            .unwrap();
        assert!(!failed.is_success());
        assert!(failed.close.is_ok());
        let reply = failed.task.unwrap();
        assert_eq!(reply.settlement, RemoteLeaseSettlement::Aborted);
        assert!(matches!(reply.outcome,
            Outcome::Ok(TypedRemoteOutcome::Failed(message)) if message == "declared application failure"));
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 2);
        fixture.finish(&cx).await;
    });
}

#[test]
fn typed_admitted_owned_refusals_release_reservations_without_dispatch() {
    native(|cx, runtime| async move {
        let mut fixture = Fixture::new(&cx, runtime).await;
        let node = NodeId::new("worker");
        for inline in [false, true] {
            let prepared = PreparedTypedRemoteCall::<Add>::encode(&(20, 22), limits()).unwrap();
            let reservation = fixture
                .admitted
                .reserve(&cx, &node, prepared.encoded_len() + 1, WAIT)
                .await
                .unwrap();
            let error = if inline {
                prepared
                    .run_admitted_owned(&cx, reservation, LEASE, owned_config())
                    .await
                    .unwrap_err()
            } else {
                prepared
                    .spawn_admitted_owned(&cx, reservation, LEASE, owned_config())
                    .unwrap_err()
            };
            assert!(matches!(
                error,
                TypedRemoteRunError::NativeOwned(NativeRemoteOwnedError::Admission(
                    NativeRemoteAdmissionError::InputLength
                ))
            ));
            assert_eq!(fixture.admitted.usage().buffer_bytes, 0);
        }

        let prepared = PreparedTypedRemoteCall::<Add>::encode(&(20, 22), limits()).unwrap();
        let reservation = fixture
            .admitted
            .reserve(&cx, &node, prepared.encoded_len(), WAIT)
            .await
            .unwrap();
        let mut expired = owned_config();
        expired.timeout = Duration::ZERO;
        assert!(matches!(
            prepared.spawn_admitted_owned(&cx, reservation, LEASE, expired),
            Err(TypedRemoteRunError::NativeOwned(
                NativeRemoteOwnedError::Ownership(RemoteRunError::Timeout)
            )),
        ));
        assert_eq!(fixture.admitted.usage().buffer_bytes, 0);

        let prepared = PreparedTypedRemoteCall::<Add>::encode(&(20, 22), limits()).unwrap();
        let reservation = fixture
            .admitted
            .reserve(&cx, &node, prepared.encoded_len(), WAIT)
            .await
            .unwrap();
        fixture.admitted.begin_drain();
        assert!(matches!(
            prepared
                .run_admitted_owned(&cx, reservation, LEASE, owned_config())
                .await,
            Err(TypedRemoteRunError::NativeOwned(
                NativeRemoteOwnedError::Admission(NativeRemoteAdmissionError::Closed)
            )),
        ));
        assert_eq!(fixture.admitted.usage().buffer_bytes, 0);
        assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
        assert!(!fixture.gate.parked.load(Ordering::Acquire));
        fixture.finish(&cx).await;
    });
}

#[test]
fn typed_admitted_owned_parent_close_and_handle_drop_keep_parked_driver_credit() {
    native(|cx, runtime| async move {
        for drop_handle in [false, true] {
            let mut fixture = Fixture::new(&cx, runtime.clone()).await;
            let node = NodeId::new("worker");
            let boundary = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            assert!(boundary.cx().remote().is_none());
            let prepared = PreparedTypedRemoteCall::<Wait>::encode(&(), limits()).unwrap();
            let reservation = fixture
                .admitted
                .reserve(&cx, &node, prepared.encoded_len(), WAIT)
                .await
                .unwrap();
            let mut call = Some(
                prepared
                    .spawn_admitted_owned(boundary.cx(), reservation, LEASE, owned_config())
                    .unwrap(),
            );
            fixture.gate.wait(&fixture.gate.parked).await;
            assert!(!call.as_ref().unwrap().is_finished());

            let mut waiting = Box::pin(fixture.admitted.reserve(&cx, &node, 0, WAIT));
            poll_fn(|task| {
                assert!(waiting.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(fixture.admitted.usage().waiters, 1);
            if drop_handle {
                drop(call.take());
            }
            let mut closing = Box::pin(boundary.close());
            {
                let mut cancelled = pin!(fixture.gate.wait(&fixture.gate.cancelled));
                poll_fn(|task| {
                    assert!(
                        closing.as_mut().poll(task).is_pending(),
                        "the parent must await the peer's withheld cleanup"
                    );
                    cancelled.as_mut().poll(task)
                })
                .await;
            }
            assert!(!fixture.gate.retired.load(Ordering::Acquire));
            assert_eq!(fixture.admitted.usage().buffer_bytes, CHARGE);
            assert_eq!(fixture.admitted.usage().in_flight, 1);
            assert_eq!(
                fixture.admitted.usage().waiters,
                1,
                "cancellation progresses despite full data and waiter capacity"
            );
            if let Some(call) = call.as_mut() {
                assert!(call.try_join().unwrap().is_none());
            }
            fixture.gate.release();
            closing.await.unwrap();
            assert!(fixture.gate.retired.load(Ordering::Acquire));
            if let Some(call) = call.as_mut() {
                assert_eq!(
                    fixture.admitted.usage().buffer_bytes,
                    CHARGE,
                    "parent close does not consume the typed result"
                );
                let report = call.join(&cx).await.unwrap();
                assert!(!report.is_success());
                assert!(report.close.is_ok());
                assert!(report.cancel_error.is_none());
                let reply = report.task.unwrap();
                assert_eq!(reply.settlement, RemoteLeaseSettlement::Aborted);
                assert!(reply.cancellation.is_some());
                assert!(matches!(
                    reply.outcome,
                    Outcome::Ok(TypedRemoteOutcome::Cancelled(_))
                ));
            }
            let reusable = waiting.await.unwrap();
            drop(reusable);
            assert_eq!(fixture.admitted.usage().buffer_bytes, 0);
            assert!(!cx.is_cancel_requested());
            fixture.finish(&cx).await;
        }
    });
}

#[test]
fn typed_admitted_owned_inline_abandonment_drains_and_unpolled_drop_never_dispatches() {
    native(|cx, runtime| async move {
        let mut fixture = Fixture::new(&cx, runtime).await;
        let node = NodeId::new("worker");
        let prepared = PreparedTypedRemoteCall::<Wait>::encode(&(), limits()).unwrap();
        let reservation = fixture
            .admitted
            .reserve(&cx, &node, prepared.encoded_len(), WAIT)
            .await
            .unwrap();
        let never_polled = prepared.run_admitted_owned(&cx, reservation, LEASE, owned_config());
        assert_eq!(fixture.admitted.usage().buffer_bytes, CHARGE);
        drop(never_polled);
        assert_eq!(fixture.admitted.usage().buffer_bytes, 0);
        assert!(!fixture.gate.parked.load(Ordering::Acquire));

        let boundary = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .unwrap();
        let owner = boundary.cx().clone();
        let prepared = PreparedTypedRemoteCall::<Wait>::encode(&(), limits()).unwrap();
        let reservation = fixture
            .admitted
            .reserve(&cx, &node, prepared.encoded_len(), WAIT)
            .await
            .unwrap();
        let mut call =
            Box::pin(prepared.run_admitted_owned(&owner, reservation, LEASE, owned_config()));
        {
            let mut parked = pin!(fixture.gate.wait(&fixture.gate.parked));
            poll_fn(|task| {
                assert!(call.as_mut().poll(task).is_pending());
                parked.as_mut().poll(task)
            })
            .await;
        }
        drop(call);
        fixture.gate.wait(&fixture.gate.cancelled).await;
        assert_eq!(fixture.admitted.usage().buffer_bytes, CHARGE);
        assert!(!fixture.gate.retired.load(Ordering::Acquire));
        let mut closing = Box::pin(boundary.close());
        poll_fn(|task| {
            assert!(closing.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
        fixture.gate.release();
        closing.await.unwrap();
        assert!(fixture.gate.retired.load(Ordering::Acquire));
        let reusable = fixture.admitted.reserve(&cx, &node, 0, WAIT).await.unwrap();
        drop(reusable);
        assert_eq!(fixture.admitted.usage().buffer_bytes, 0);
        fixture.finish(&cx).await;
    });
}
