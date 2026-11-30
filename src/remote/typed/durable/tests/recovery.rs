//! Local operator recovery against real durable files and native runtimes.
//!
//! These tests dispatch through a separate authenticated registry fixture. They
//! do not exercise V2/V3 transport retries: those services may retain an earlier
//! refusal for the same peer/key independently of the durable journal.

use super::*;
use crate::remote::durable::DurableRemoteAdmission;
use crate::runtime::JoinError;
use std::num::NonZeroUsize;

static RECOVERY_DECODES: [AtomicUsize; 3] = [
    AtomicUsize::new(0),
    AtomicUsize::new(0),
    AtomicUsize::new(0),
];

#[derive(Serialize)]
struct RecoveryInput<const SLOT: usize>(u64);

impl<const SLOT: usize> HasSchema for RecoveryInput<SLOT> {
    fn schema() -> SchemaDescriptor {
        u64::schema()
    }
}

impl<'de, const SLOT: usize> Deserialize<'de> for RecoveryInput<SLOT> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        RECOVERY_DECODES[SLOT].fetch_add(1, Ordering::SeqCst);
        u64::deserialize(deserializer).map(Self)
    }
}

struct Recover<const SLOT: usize>;

impl<const SLOT: usize> TypedRemoteComputation for Recover<SLOT> {
    const NAME: &'static str = match SLOT {
        0 => "typed.durable.recovery.identity",
        1 => "typed.durable.recovery.decisions",
        _ => "typed.durable.recovery.active",
    };
    type Input = RecoveryInput<SLOT>;
    type Output = u64;
}

fn provision_pending<C: TypedRemoteComputation>(
    entries: &[(u128, &[u8])],
) -> (JournalFile, DurableRemoteJournal) {
    let (file, mut journal) = JournalFile::create::<C>();
    for (key, bytes) in entries {
        let decision = journal
            .admit(
                &NodeId::new(PEER),
                IdempotencyKey::from_raw(*key),
                bytes,
                1000,
            )
            .unwrap();
        let DurableRemoteAdmission::Execute(reservation) = decision else {
            panic!("a new journal entry must reserve execution");
        };
        // No terminal is supplied: reopening must recover this exact pending
        // fence, as after an interrupted process with uncertain external effects.
        drop(reservation);
    }
    drop(journal);
    let journal = file.reopen::<C>().unwrap();
    assert_eq!(journal.records(), entries.len() as u64);
    (file, journal)
}

fn assert_recovery_refused(result: Result<RemoteOutcome, RemoteComputationDispatchError>) {
    match result {
        Err(RemoteComputationDispatchError::Execution(RemoteError::TransportError(_))) => {}
        other => panic!("recovery must preserve an unresolved fence: {other:?}"),
    }
}

fn assert_codec_refused(result: Result<RemoteOutcome, RemoteComputationDispatchError>) {
    match result {
        Err(RemoteComputationDispatchError::Execution(RemoteError::SerializationError(_))) => {}
        other => panic!("codec refusal must preserve an unresolved fence: {other:?}"),
    }
}

fn assert_cancelled(result: Result<RemoteOutcome, RemoteComputationDispatchError>) {
    match result {
        Err(RemoteComputationDispatchError::Execution(RemoteError::Cancelled(_))) => {}
        other => panic!("operator cancellation must preserve an unresolved fence: {other:?}"),
    }
}

fn assert_exact_success(actual: &RemoteOutcome, expected: &RemoteOutcome) {
    match (actual, expected) {
        (RemoteOutcome::Success(actual), RemoteOutcome::Success(expected)) => {
            assert_eq!(actual, expected);
        }
        other => panic!("expected exactly replayed successful terminal bytes: {other:?}"),
    }
}

#[test]
fn reconciliation_checks_exact_pending_identity_before_decoding_or_resolving() {
    matrix(|workers, sharded| {
        RECOVERY_DECODES[0].store(0, Ordering::SeqCst);
        let input =
            PreparedTypedRemoteCall::<Recover<0>>::encode(&RecoveryInput(42), codec_limits())
                .unwrap();
        let conflict =
            PreparedTypedRemoteCall::<Recover<0>>::encode(&RecoveryInput(43), codec_limits())
                .unwrap();
        let (file, journal) =
            provision_pending::<Recover<0>>(&[(1, input.encoded_input()), (2, b"{}")]);
        let owner = Arc::new(DurableRemoteComputation::new(journal, || 1001));
        let resolutions = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&resolutions);
        let mut recovery = RemoteComputationRegistry::new();
        owner
            .register_typed_json_reconciliation::<Recover<0>, _, _>(
                &mut recovery,
                codec_limits(),
                move |_, _| {
                    observed.fetch_add(1, Ordering::SeqCst);
                    async { Some(TypedRemoteOutcome::Success(99)) }
                },
            )
            .unwrap();
        let native = runtime(workers, sharded);
        run(&native, async {
            let cx = Cx::current().unwrap();
            let oversize = vec![0; journal_limits().max_input_bytes + 1];
            for (peer, key, bytes) in [
                (PEER, 99, input.encoded_input()),
                ("different-authenticated-peer", 1, input.encoded_input()),
                (PEER, 1, conflict.encoded_input()),
                (PEER, 1, b"{}".as_slice()),
                (PEER, 1, oversize.as_slice()),
            ] {
                assert_recovery_refused(
                    dispatch::<Recover<0>>(&cx, &recovery, peer, key, bytes).await,
                );
                assert!(!owner.in_flight());
                assert_eq!(RECOVERY_DECODES[0].load(Ordering::SeqCst), 0);
                assert_eq!(resolutions.load(Ordering::SeqCst), 0);
            }
            // This exact pending fence exists, but its typed envelope is
            // invalid. Even then, the application resolver must not run.
            assert_codec_refused(dispatch::<Recover<0>>(&cx, &recovery, PEER, 2, b"{}").await);
            assert!(!owner.in_flight());
            assert_eq!(RECOVERY_DECODES[0].load(Ordering::SeqCst), 0);
            assert_eq!(resolutions.load(Ordering::SeqCst), 0);
        });
        drop(recovery);
        drop(owner);
        drained(&native);

        let mut journal = file.reopen::<Recover<0>>().unwrap();
        assert_eq!(
            journal.records(),
            2,
            "refusal must append no terminal or new reservation"
        );
        for (key, bytes) in [(1, input.encoded_input()), (2, b"{}".as_slice())] {
            assert!(matches!(
                journal.admit(
                    &NodeId::new(PEER),
                    IdempotencyKey::from_raw(key),
                    bytes,
                    1002
                ),
                Err(DurableRemoteError::InDoubt)
            ));
        }
        assert_eq!(journal.records(), 2);
    });
}

#[derive(Clone, Copy)]
enum Resolution {
    Unknown,
    EncodeRefused,
    Cancelled,
    Established,
}

fn recovery_registry(
    owner: &Arc<DurableRemoteComputation>,
    resolutions: &Arc<AtomicUsize>,
    input: &[u8],
    resolution: Resolution,
) -> RemoteComputationRegistry {
    let mut registry = RemoteComputationRegistry::new();
    let resolutions = Arc::clone(resolutions);
    let expected = input.to_vec();
    let limits = if matches!(resolution, Resolution::EncodeRefused) {
        TypedRemoteLimits::new(4096, 0)
    } else {
        codec_limits()
    };
    owner
        .register_typed_json_reconciliation::<Recover<1>, _, _>(
            &mut registry,
            limits,
            move |cx, request| {
                resolutions.fetch_add(1, Ordering::SeqCst);
                assert_eq!(request.peer_node(), &NodeId::new(PEER));
                assert_eq!(request.idempotency_key(), IdempotencyKey::from_raw(7));
                assert_eq!(request.input().0, 42);
                assert_eq!(request.encoded_input(), expected.as_slice());
                let input = request.into_input();
                async move {
                    match resolution {
                        Resolution::Unknown => None,
                        Resolution::Cancelled => {
                            cx.cancel_with(
                                crate::types::CancelKind::User,
                                Some("operator reconciliation cancelled before persistence"),
                            );
                            Some(TypedRemoteOutcome::Success(input.0 + 1))
                        }
                        Resolution::EncodeRefused | Resolution::Established => {
                            Some(TypedRemoteOutcome::Success(input.0 + 1))
                        }
                    }
                }
            },
        )
        .unwrap();
    registry
}

fn execution_registry(
    owner: &Arc<DurableRemoteComputation>,
    effects: &Arc<AtomicUsize>,
) -> RemoteComputationRegistry {
    let mut registry = RemoteComputationRegistry::new();
    let effects = Arc::clone(effects);
    owner
        .register_typed_json::<Recover<1>, _, _>(&mut registry, codec_limits(), move |_, input| {
            effects.fetch_add(1, Ordering::SeqCst);
            async move { TypedRemoteOutcome::Success(input.0) }
        })
        .unwrap();
    registry
}

#[test]
fn unsuccessful_resolution_preserves_fence_then_established_result_replays_after_restart() {
    matrix(|workers, sharded| {
        RECOVERY_DECODES[1].store(0, Ordering::SeqCst);
        let input =
            PreparedTypedRemoteCall::<Recover<1>>::encode(&RecoveryInput(42), codec_limits())
                .unwrap();
        let (file, journal) = provision_pending::<Recover<1>>(&[(7, input.encoded_input())]);
        drop(journal);
        let resolutions = Arc::new(AtomicUsize::new(0));
        let effects = Arc::new(AtomicUsize::new(0));

        for resolution in [
            Resolution::Unknown,
            Resolution::EncodeRefused,
            Resolution::Cancelled,
        ] {
            let journal = file.reopen::<Recover<1>>().unwrap();
            let owner = Arc::new(DurableRemoteComputation::new(journal, || 1001));
            let recovery = Arc::new(recovery_registry(
                &owner,
                &resolutions,
                input.encoded_input(),
                resolution,
            ));
            let execution = execution_registry(&owner, &effects);
            let native = runtime(workers, sharded);
            run(&native, async {
                let cx = Cx::current().unwrap();
                if matches!(resolution, Resolution::Cancelled) {
                    // Cancellation belongs to this operator task, not the
                    // runtime root used to verify the still-pending fence.
                    let registry = Arc::clone(&recovery);
                    let bytes = input.encoded_input().to_vec();
                    let mut task = cx
                        .spawn(move |cx| async move {
                            assert_cancelled(
                                dispatch::<Recover<1>>(&cx, &registry, PEER, 7, &bytes).await,
                            );
                        })
                        .unwrap();
                    match task.join(&cx).await {
                        Ok(()) | Err(JoinError::Cancelled(_)) => {}
                        other => panic!("cancelled resolver must retire without panic: {other:?}"),
                    }
                } else {
                    let result =
                        dispatch::<Recover<1>>(&cx, &recovery, PEER, 7, input.encoded_input())
                            .await;
                    if matches!(resolution, Resolution::EncodeRefused) {
                        assert_codec_refused(result);
                    } else {
                        assert_recovery_refused(result);
                    }
                }
                assert!(!owner.in_flight());
                // A failed recovery never authorizes the original effect to
                // execute again, even through the ordinary computation registry.
                assert_recovery_refused(
                    dispatch::<Recover<1>>(&cx, &execution, PEER, 7, input.encoded_input()).await,
                );
                assert_eq!(effects.load(Ordering::SeqCst), 0);
            });
            drop(recovery);
            drop(execution);
            drop(owner);
            drained(&native);
            assert_eq!(
                file.reopen::<Recover<1>>().unwrap().records(),
                1,
                "None, codec refusal, and cancellation must leave only the pending fence",
            );
        }
        assert_eq!(resolutions.load(Ordering::SeqCst), 3);
        assert_eq!(RECOVERY_DECODES[1].load(Ordering::SeqCst), 3);

        let journal = file.reopen::<Recover<1>>().unwrap();
        let owner = Arc::new(DurableRemoteComputation::new(journal, || 1002));
        let recovery = recovery_registry(
            &owner,
            &resolutions,
            input.encoded_input(),
            Resolution::Established,
        );
        let execution = execution_registry(&owner, &effects);
        let native = runtime(workers, sharded);
        let terminal = run(&native, async {
            let cx = Cx::current().unwrap();
            let terminal = dispatch::<Recover<1>>(&cx, &recovery, PEER, 7, input.encoded_input())
                .await
                .unwrap();
            assert!(matches!(
                input.decode_outcome(terminal.clone()).unwrap(),
                TypedRemoteOutcome::Success(43),
            ));
            assert_exact_success(
                &dispatch::<Recover<1>>(&cx, &recovery, PEER, 7, input.encoded_input())
                    .await
                    .unwrap(),
                &terminal,
            );
            assert_exact_success(
                &dispatch::<Recover<1>>(&cx, &execution, PEER, 7, input.encoded_input())
                    .await
                    .unwrap(),
                &terminal,
            );
            terminal
        });
        assert_eq!(resolutions.load(Ordering::SeqCst), 4);
        assert_eq!(RECOVERY_DECODES[1].load(Ordering::SeqCst), 4);
        assert_eq!(effects.load(Ordering::SeqCst), 0);
        drop(recovery);
        drop(execution);
        drop(owner);
        drained(&native);

        let journal = file.reopen::<Recover<1>>().unwrap();
        assert_eq!(journal.records(), 2);
        let owner = Arc::new(DurableRemoteComputation::new(journal, || 1003));
        let recovery = recovery_registry(
            &owner,
            &resolutions,
            input.encoded_input(),
            Resolution::Unknown,
        );
        let execution = execution_registry(&owner, &effects);
        let native = runtime(workers, sharded);
        run(&native, async {
            let cx = Cx::current().unwrap();
            for registry in [&recovery, &execution] {
                let replay = dispatch::<Recover<1>>(&cx, registry, PEER, 7, input.encoded_input())
                    .await
                    .unwrap();
                assert_exact_success(&replay, &terminal);
                assert!(matches!(
                    input.decode_outcome(replay).unwrap(),
                    TypedRemoteOutcome::Success(43),
                ));
            }
        });
        assert_eq!(resolutions.load(Ordering::SeqCst), 4);
        assert_eq!(RECOVERY_DECODES[1].load(Ordering::SeqCst), 4);
        assert_eq!(effects.load(Ordering::SeqCst), 0);
        drop(recovery);
        drop(execution);
        drop(owner);
        drained(&native);
        assert_eq!(file.reopen::<Recover<1>>().unwrap().records(), 2);
    });
}

#[derive(Default)]
struct ActiveGate {
    started: AtomicBool,
    release: AtomicBool,
    changed: Notify,
}

struct ActiveRelease(Arc<ActiveGate>);

impl Drop for ActiveRelease {
    fn drop(&mut self) {
        self.0.release.store(true, Ordering::Release);
        self.0.changed.notify_waiters();
    }
}

#[test]
fn reconciliation_excludes_active_concurrent_execution_and_replays_its_terminal() {
    matrix(|workers, sharded| {
        RECOVERY_DECODES[2].store(0, Ordering::SeqCst);
        let (file, journal) = JournalFile::create::<Recover<2>>();
        let owner = Arc::new(
            DurableRemoteComputation::new(journal, || 1000)
                .with_concurrency_limit(NonZeroUsize::new(2).unwrap()),
        );
        let gates = Arc::new(ActiveGate::default());
        let effects = Arc::new(AtomicUsize::new(0));
        let resolutions = Arc::new(AtomicUsize::new(0));
        let mut execution = RemoteComputationRegistry::new();
        let body_gates = Arc::clone(&gates);
        let observed_effects = Arc::clone(&effects);
        owner
            .register_typed_json::<Recover<2>, _, _>(
                &mut execution,
                codec_limits(),
                move |_, input| {
                    observed_effects.fetch_add(1, Ordering::SeqCst);
                    let gates = Arc::clone(&body_gates);
                    async move {
                        gates.started.store(true, Ordering::Release);
                        gates.changed.notify_waiters();
                        gates
                            .changed
                            .wait_until(|| gates.release.load(Ordering::Acquire))
                            .await;
                        TypedRemoteOutcome::Success(input.0)
                    }
                },
            )
            .unwrap();
        let mut recovery = RemoteComputationRegistry::new();
        let observed_resolutions = Arc::clone(&resolutions);
        owner
            .register_typed_json_reconciliation::<Recover<2>, _, _>(
                &mut recovery,
                codec_limits(),
                move |_, _| {
                    observed_resolutions.fetch_add(1, Ordering::SeqCst);
                    async { Some(TypedRemoteOutcome::Success(900)) }
                },
            )
            .unwrap();
        let input =
            PreparedTypedRemoteCall::<Recover<2>>::encode(&RecoveryInput(42), codec_limits())
                .unwrap();
        let native = runtime(workers, sharded);
        // This guard must release the handler before Runtime drop on unwinding.
        let _release = ActiveRelease(Arc::clone(&gates));
        run(&native, async {
            let cx = Cx::current().unwrap();
            let mut pending = Box::pin(dispatch::<Recover<2>>(
                &cx,
                &execution,
                PEER,
                11,
                input.encoded_input(),
            ));
            let mut started = Box::pin(
                gates
                    .changed
                    .wait_until(|| gates.started.load(Ordering::Acquire)),
            );
            poll_fn(|task| {
                assert!(pending.as_mut().poll(task).is_pending());
                started.as_mut().poll(task)
            })
            .await;
            drop(started);
            assert!(owner.in_flight());
            assert_eq!(effects.load(Ordering::SeqCst), 1);
            assert_eq!(RECOVERY_DECODES[2].load(Ordering::SeqCst), 1);
            assert_recovery_refused(
                dispatch::<Recover<2>>(&cx, &recovery, PEER, 11, input.encoded_input()).await,
            );
            assert_eq!(resolutions.load(Ordering::SeqCst), 0);
            assert_eq!(RECOVERY_DECODES[2].load(Ordering::SeqCst), 1);
            assert!(owner.in_flight());

            gates.release.store(true, Ordering::Release);
            gates.changed.notify_waiters();
            let terminal = pending.await.unwrap();
            assert!(matches!(
                input.decode_outcome(terminal.clone()).unwrap(),
                TypedRemoteOutcome::Success(42),
            ));
            assert!(!owner.in_flight());
            assert_exact_success(
                &dispatch::<Recover<2>>(&cx, &recovery, PEER, 11, input.encoded_input())
                    .await
                    .unwrap(),
                &terminal,
            );
            assert_eq!(resolutions.load(Ordering::SeqCst), 0);
            assert_eq!(RECOVERY_DECODES[2].load(Ordering::SeqCst), 1);
            assert_eq!(effects.load(Ordering::SeqCst), 1);
        });
        drop(recovery);
        drop(execution);
        drop(owner);
        drained(&native);
        assert_eq!(file.reopen::<Recover<2>>().unwrap().records(), 2);
    });
}
