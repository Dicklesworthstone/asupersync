//! Actual native admission journeys for the opt-in strict spawn policy.

use super::{Runtime, RuntimeBuilder};
use crate::actor::{Actor, ManagedActorConfig, ManagedActorSpawnError};
use crate::channel::oneshot;
use crate::cx::macaroon::{
    CaveatPredicate, MacaroonToken, RevocationClocks, RevocationLimits, RevocationSet,
};
use crate::cx::{ChildRegionSpec, Cx, SpawnBatchError};
use crate::gen_server::{
    CastOverflowPolicy, GenServer, ManagedGenServerConfig, ManagedGenServerSpawnError, Reply,
};
use crate::runtime::{JoinError, SpawnError};
use crate::security::key::AuthKey;
use crate::supervision::{
    NameCollisionPolicy, NameRegistrationPolicy, SupervisionConfig, SupervisionStrategy,
};
use crate::time::{TimerDriverHandle, VirtualClock};
use crate::types::{Budget, Time};
use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

const MODES: [(bool, bool); 4] = [(true, false), (true, true), (false, false), (false, true)];

fn builder(current_thread: bool, sharded: bool) -> RuntimeBuilder {
    let builder = if current_thread {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread().worker_threads(2)
    };
    builder.with_sharded_state(sharded)
}

/// `block_on` can return while a worker still puts away what the last task of a closed region
/// has left, such as the region's heap. What is forgotten stays, and fails here.
fn assert_becomes_quiescent(runtime: &Runtime) {
    let limit = Instant::now() + Duration::from_secs(10);
    while !runtime.is_quiescent() {
        assert!(Instant::now() < limit, "the runtime still has work");
        std::thread::yield_now();
    }
}

fn token(key: &AuthKey, cx: &Cx) -> MacaroonToken {
    MacaroonToken::mint(
        key,
        &format!("spawn:region_{}", cx.region_id().as_u64()),
        "native-test",
    )
}

fn denied<T>(result: Result<T, SpawnError>) {
    assert!(matches!(
        result,
        Err(SpawnError::AuthorizationDenied { .. })
    ));
}

#[derive(Debug)]
struct ScopeServiceProbe {
    callbacks: Arc<AtomicUsize>,
    total: u32,
    stopped: bool,
    inherited_token: bool,
}

impl ScopeServiceProbe {
    fn new(callbacks: &Arc<AtomicUsize>) -> Self {
        Self {
            callbacks: Arc::clone(callbacks),
            total: 0,
            stopped: false,
            inherited_token: false,
        }
    }
}

impl Actor for ScopeServiceProbe {
    type Message = u32;

    fn on_start(&mut self, cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.callbacks.fetch_add(1, Ordering::SeqCst);
        self.inherited_token = cx.macaroon().is_some();
        Box::pin(async {})
    }

    fn handle(&mut self, _: &Cx, msg: u32) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.callbacks.fetch_add(1, Ordering::SeqCst);
        self.total += msg;
        Box::pin(async {})
    }

    fn on_stop(&mut self, _: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.callbacks.fetch_add(1, Ordering::SeqCst);
        self.stopped = true;
        Box::pin(async {})
    }
}

impl GenServer for ScopeServiceProbe {
    type Call = ();
    type Reply = u32;
    type Cast = u32;
    type Info = ();

    fn handle_call(
        &mut self,
        _: &Cx,
        (): (),
        reply: Reply<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        assert!(matches!(
            reply.send(self.total),
            crate::gen_server::ReplyOutcome::Committed(_)
        ));
        Box::pin(async {})
    }

    fn handle_cast(&mut self, cx: &Cx, msg: u32) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Actor::handle(self, cx, msg)
    }

    fn on_start(&mut self, cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Actor::on_start(self, cx)
    }

    fn on_stop(&mut self, cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Actor::on_stop(self, cx)
    }

    fn cast_overflow_policy(&self) -> CastOverflowPolicy {
        self.callbacks.fetch_add(1, Ordering::SeqCst);
        CastOverflowPolicy::Reject
    }
}

fn assert_scope_service_refusals(runtime: &Runtime, cx: &Cx, expected: &SpawnError) {
    fn refused<T>(result: Result<T, SpawnError>, expected: &SpawnError) {
        let Err(error) = result else {
            panic!("scope service spawn must be refused before task creation");
        };
        assert_eq!(&error, expected);
    }

    let scope = cx.scope();
    let callbacks = Arc::new(AtomicUsize::new(0));
    let factories = Arc::new(AtomicUsize::new(0));
    let mut state = runtime.inner.state.lock().unwrap();
    let before = (
        state.live_task_count(),
        state.region(scope.region_id()).unwrap().task_count(),
        state.pending_obligation_count(),
    );
    // Zero capacity would panic if mailbox construction preceded admission.
    for capacity in [0, 4] {
        refused(
            scope.spawn_actor(&mut state, cx, ScopeServiceProbe::new(&callbacks), capacity),
            expected,
        );
        let factory_calls = Arc::clone(&factories);
        let actor_callbacks = Arc::clone(&callbacks);
        refused(
            scope.spawn_supervised_actor(
                &mut state,
                cx,
                move || {
                    factory_calls.fetch_add(1, Ordering::SeqCst);
                    ScopeServiceProbe::new(&actor_callbacks)
                },
                SupervisionStrategy::Stop,
                capacity,
            ),
            expected,
        );
        refused(
            scope.spawn_gen_server(&mut state, cx, ScopeServiceProbe::new(&callbacks), capacity),
            expected,
        );
        assert_eq!(
            (
                state.live_task_count(),
                state.region(scope.region_id()).unwrap().task_count(),
                state.pending_obligation_count(),
            ),
            before,
            "refusal must not mint tasks or leave region bookkeeping behind"
        );
        assert_eq!(callbacks.load(Ordering::SeqCst), 0);
        assert_eq!(factories.load(Ordering::SeqCst), 0);
        assert_eq!(cx.pending_spawn_counter_handle().unwrap().count(), 0);
    }
}

#[test]
fn scope_service_spawns_refuse_missing_or_invalid_authority_before_effects() {
    for (current_thread, sharded) in MODES {
        let key = AuthKey::from_seed(111);
        let runtime = builder(current_thread, sharded)
            .require_spawn_authorization(key.clone())
            .build()
            .unwrap();
        runtime.block_on(async {
            let root = Cx::current().unwrap();
            let expected = SpawnError::AuthorizationDenied {
                region: root.region_id(),
                cx_id: format!("{:?}", root.task_id()),
            };
            assert_scope_service_refusals(&runtime, &root, &expected);
            let wrong_key = root
                .clone()
                .with_macaroon(token(&AuthKey::from_seed(112), &root));
            assert_scope_service_refusals(&runtime, &wrong_key, &expected);
            let wrong_operation = root.clone().with_macaroon(
                token(&key, &root)
                    .add_caveat(CaveatPredicate::Custom("operation".into(), "read".into())),
            );
            assert_scope_service_refusals(&runtime, &wrong_operation, &expected);
        });
        assert_becomes_quiescent(&runtime);
    }
}

#[test]
fn scope_service_spawns_cannot_escape_the_ambient_spawn_restriction() {
    for (current_thread, sharded) in MODES {
        for strict in [false, true] {
            let key = AuthKey::from_seed(113);
            let config = builder(current_thread, sharded);
            let config = if strict {
                config.require_spawn_authorization(key.clone())
            } else {
                config
            };
            let runtime = config.build().unwrap();
            runtime.block_on(async {
                let root = Cx::current().unwrap();
                let authorized = root.clone().with_macaroon(token(&key, &root));
                let restricted = {
                    let _guard = authorized
                        .restrict::<crate::cx::cap::None>()
                        .set_current_restricted();
                    Cx::current().unwrap()
                };
                assert_scope_service_refusals(
                    &runtime,
                    &restricted,
                    &SpawnError::RuntimeUnavailable,
                );
            });
            assert_becomes_quiescent(&runtime);
        }
    }
}

#[test]
fn scope_service_spawns_accept_valid_authority_and_preserve_legacy_mode() {
    // Legacy state-threaded producers register in the unified task table.
    // Refusal above is exercised in all four modes before table selection.
    for current_thread in [false, true] {
        for policy in ["unconfigured", "legacy", "required"] {
            let key = AuthKey::from_seed(114);
            let config = builder(current_thread, false);
            let config = match policy {
                "required" => config.require_spawn_authorization(key.clone()),
                "legacy" => config.with_spawn_authorization_key(key.clone()),
                _ => config,
            };
            let runtime = config.build().unwrap();
            let callbacks = Arc::new(AtomicUsize::new(0));
            let factories = Arc::new(AtomicUsize::new(0));
            runtime.block_on(async {
                let root = Cx::current().unwrap();
                let region = root
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                let caller = if policy == "required" {
                    region.cx().clone().with_macaroon(token(&key, region.cx()))
                } else {
                    region.cx().clone()
                };
                let scope = caller.scope();
                let (mut actor, mut supervised, mut server) = {
                    let mut state = runtime.inner.state.lock().unwrap();
                    let (actor, stored) = scope
                        .spawn_actor(&mut state, &caller, ScopeServiceProbe::new(&callbacks), 4)
                        .unwrap();
                    state.store_spawned_task(actor.task_id(), stored);
                    let factory_calls = Arc::clone(&factories);
                    let actor_callbacks = Arc::clone(&callbacks);
                    let (supervised, stored) = scope
                        .spawn_supervised_actor(
                            &mut state,
                            &caller,
                            move || {
                                factory_calls.fetch_add(1, Ordering::SeqCst);
                                ScopeServiceProbe::new(&actor_callbacks)
                            },
                            SupervisionStrategy::Stop,
                            4,
                        )
                        .unwrap();
                    state.store_spawned_task(supervised.task_id(), stored);
                    let (server, stored) = scope
                        .spawn_gen_server(
                            &mut state,
                            &caller,
                            ScopeServiceProbe::new(&callbacks),
                            4,
                        )
                        .unwrap();
                    state.store_spawned_task(server.task_id(), stored);
                    (actor, supervised, server)
                };
                actor.try_send(7).unwrap();
                supervised.try_send(11).unwrap();
                server.try_cast(13).unwrap();
                actor.stop();
                supervised.stop();
                server.stop();
                for task_id in [actor.task_id(), supervised.task_id(), server.task_id()] {
                    runtime
                        .inner
                        .scheduler
                        .inject_ready(task_id, scope.budget().priority);
                }
                let results = [
                    actor.join(&root).await.unwrap(),
                    supervised.join(&root).await.unwrap(),
                    server.join(&root).await.unwrap(),
                ];
                for (result, total) in results.into_iter().zip([7, 11, 13]) {
                    assert_eq!(result.total, total);
                    assert!(result.stopped);
                    assert_eq!(result.inherited_token, policy == "required");
                }
                region.close().await.unwrap();
            });
            assert_eq!(factories.load(Ordering::SeqCst), 1);
            // Init, one message and stop per service, plus the server policy.
            assert_eq!(callbacks.load(Ordering::SeqCst), 10);
            assert_becomes_quiescent(&runtime);
        }
    }
}

fn assert_native_service_refusals(cx: &Cx, expected: &SpawnError) {
    fn refused<T>(result: Result<T, SpawnError>, expected: &SpawnError) {
        let Err(error) = result else {
            panic!("native service spawn must be refused before setup");
        };
        assert_eq!(&error, expected);
    }

    let callbacks = Arc::new(AtomicUsize::new(0));
    let factories = Arc::new(AtomicUsize::new(0));
    let registry = Arc::new(parking_lot::Mutex::new(crate::cx::NameRegistry::new()));
    let gateway = cx.spawn_gateway_handle();
    let before = gateway
        .as_ref()
        .map(|gateway| gateway.mailbox().allocate_task_id());
    let pending = cx.pending_spawn_counter_handle();
    let pending_before = pending.as_ref().map(|pending| pending.count());
    for capacity in [0, 4] {
        refused(cx.spawn_actor(ScopeServiceProbe::new(&callbacks), capacity), expected);
        let factory_calls = Arc::clone(&factories);
        let actor_callbacks = Arc::clone(&callbacks);
        refused(
            cx.spawn_supervised_actor(
                move || {
                    factory_calls.fetch_add(1, Ordering::SeqCst);
                    ScopeServiceProbe::new(&actor_callbacks)
                },
                SupervisionStrategy::Stop,
                capacity,
            ),
            expected,
        );
        refused(
            cx.spawn_gen_server(ScopeServiceProbe::new(&callbacks), capacity),
            expected,
        );
        let factory_calls = Arc::clone(&factories);
        let actor_callbacks = Arc::clone(&callbacks);
        let managed = cx.spawn_managed_actor(
            move || {
                factory_calls.fetch_add(1, Ordering::SeqCst);
                ScopeServiceProbe::new(&actor_callbacks)
            },
            ManagedActorConfig::new(capacity, SupervisionConfig::default(), Budget::MINIMAL),
        );
        if capacity == 0 {
            // Preserve the managed API's explicit configuration refusal.
            assert!(matches!(managed, Err(ManagedActorSpawnError::InvalidMailboxCapacity)));
        } else {
            let Err(ManagedActorSpawnError::Spawn(error)) = managed else {
                panic!("managed actor must refuse before controller setup");
            };
            assert_eq!(&error, expected);
        }
        let factory_calls = Arc::clone(&factories);
        let server_callbacks = Arc::clone(&callbacks);
        let managed_server = cx.spawn_managed_gen_server(
            move || {
                factory_calls.fetch_add(1, Ordering::SeqCst);
                ScopeServiceProbe::new(&server_callbacks)
            },
            ManagedGenServerConfig::new(
                capacity,
                SupervisionConfig::default(),
                Budget::MINIMAL,
            ),
        );
        if capacity == 0 {
            assert!(matches!(
                managed_server,
                Err(ManagedGenServerSpawnError::InvalidMailboxCapacity)
            ));
        } else {
            let Err(ManagedGenServerSpawnError::Spawn(error)) = managed_server else {
                panic!("managed server must refuse before controller setup");
            };
            assert_eq!(&error, expected);
        }
        let factory_calls = Arc::clone(&factories);
        let server_callbacks = Arc::clone(&callbacks);
        let registered_server = cx.spawn_managed_gen_server_with_registry(
            move || {
                factory_calls.fetch_add(1, Ordering::SeqCst);
                ScopeServiceProbe::new(&server_callbacks)
            },
            ManagedGenServerConfig::new(
                capacity,
                SupervisionConfig::default(),
                Budget::MINIMAL,
            ),
            Arc::clone(&registry),
            NameRegistrationPolicy::Register {
                name: "unauthorized-service".into(),
                collision: NameCollisionPolicy::Wait,
            },
        );
        if capacity == 0 {
            assert!(matches!(
                registered_server,
                Err(ManagedGenServerSpawnError::InvalidMailboxCapacity)
            ));
        } else {
            let Err(ManagedGenServerSpawnError::Spawn(error)) = registered_server else {
                panic!("registered server must refuse before controller or registry setup");
            };
            assert_eq!(&error, expected);
        }
        assert!(registry.lock().is_empty());
        assert_eq!(registry.lock().waiter_count(), 0);
        assert_eq!(callbacks.load(Ordering::SeqCst), 0);
        assert_eq!(factories.load(Ordering::SeqCst), 0);
        assert_eq!(pending.as_ref().map(|pending| pending.count()), pending_before);
    }
    if let Some(before) = before {
        let after = gateway.unwrap().mailbox().allocate_task_id();
        assert_eq!(before.arena_index().generation(), after.arena_index().generation());
        assert_eq!(before.arena_index().index() + 1, after.arena_index().index());
    }
    assert_eq!(Arc::strong_count(&callbacks), 1, "no refused service is retained");
    assert_eq!(Arc::strong_count(&factories), 1, "no refused factory is retained");
    assert_eq!(Arc::strong_count(&registry), 1, "no refused registry is retained");
}

#[test]
fn native_service_spawns_refuse_missing_or_invalid_authority_before_setup() {
    for (current_thread, sharded) in MODES {
        let key = AuthKey::from_seed(115);
        let runtime = builder(current_thread, sharded)
            .require_spawn_authorization(key.clone())
            .build()
            .unwrap();
        runtime.block_on(async {
            let root = Cx::current().unwrap();
            let expected = SpawnError::AuthorizationDenied {
                region: root.region_id(),
                cx_id: format!("{:?}", root.task_id()),
            };
            assert_native_service_refusals(&root, &expected);
            let wrong_key = root
                .clone()
                .with_macaroon(token(&AuthKey::from_seed(116), &root));
            assert_native_service_refusals(&wrong_key, &expected);
            let wrong_operation = root.clone().with_macaroon(
                token(&key, &root)
                    .add_caveat(CaveatPredicate::Custom("operation".into(), "read".into())),
            );
            assert_native_service_refusals(&wrong_operation, &expected);
        });
        assert_becomes_quiescent(&runtime);
    }
}

#[test]
fn native_service_setup_cannot_escape_the_ambient_spawn_restriction() {
    for (current_thread, sharded) in MODES {
        for strict in [false, true] {
            let key = AuthKey::from_seed(117);
            let config = builder(current_thread, sharded);
            let config = if strict {
                config.require_spawn_authorization(key.clone())
            } else {
                config
            };
            let runtime = config.build().unwrap();
            runtime.block_on(async {
                let root = Cx::current().unwrap();
                let authorized = root.clone().with_macaroon(token(&key, &root));
                let restricted = {
                    let _guard = authorized
                        .restrict::<crate::cx::cap::None>()
                        .set_current_restricted();
                    Cx::current().unwrap()
                };
                assert_native_service_refusals(&restricted, &SpawnError::RuntimeUnavailable);
            });
            assert_becomes_quiescent(&runtime);
        }
    }
}

#[test]
fn native_service_setup_requires_complete_live_runtime_wiring() {
    assert_native_service_refusals(&Cx::for_testing(), &SpawnError::RuntimeUnavailable);
    for (current_thread, sharded) in MODES {
        let key = AuthKey::from_seed(118);
        let runtime = builder(current_thread, sharded)
            .require_spawn_authorization(key.clone())
            .build()
            .unwrap();
        let caller = runtime.block_on(async {
            let root = Cx::current().unwrap();
            let authorized = root.clone().with_macaroon(token(&key, &root));
            let missing_counter = authorized.clone().with_pending_spawn_counter(None);
            assert_native_service_refusals(&missing_counter, &SpawnError::RuntimeUnavailable);
            authorized
        });
        drop(runtime);
        assert_native_service_refusals(&caller, &SpawnError::RuntimeUnavailable);
    }
}

#[test]
fn native_service_spawns_accept_valid_authority_and_preserve_legacy_mode() {
    for (current_thread, sharded) in MODES {
        for policy in ["unconfigured", "legacy", "required"] {
            let key = AuthKey::from_seed(119);
            let config = builder(current_thread, sharded);
            let config = match policy {
                "required" => config.require_spawn_authorization(key.clone()),
                "legacy" => config.with_spawn_authorization_key(key.clone()),
                _ => config,
            };
            let runtime = config.build().unwrap();
            let callbacks = Arc::new(AtomicUsize::new(0));
            let factories = Arc::new(AtomicUsize::new(0));
            runtime.block_on(async {
                let root = Cx::current().unwrap();
                let region = root
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                let caller = if policy == "required" {
                    region.cx().clone().with_macaroon(token(&key, region.cx()))
                } else {
                    region.cx().clone()
                };
                let mut actor = caller.spawn_actor(ScopeServiceProbe::new(&callbacks), 4).unwrap();
                let factory_calls = Arc::clone(&factories);
                let actor_callbacks = Arc::clone(&callbacks);
                let mut supervised = caller
                    .spawn_supervised_actor(
                        move || {
                            factory_calls.fetch_add(1, Ordering::SeqCst);
                            ScopeServiceProbe::new(&actor_callbacks)
                        },
                        SupervisionStrategy::Stop,
                        4,
                    )
                    .unwrap();
                let mut server = caller
                    .spawn_gen_server(ScopeServiceProbe::new(&callbacks), 4)
                    .unwrap();
                actor.wait_ready(&root).await.unwrap();
                supervised.wait_ready(&root).await.unwrap();
                server.wait_ready(&root).await.unwrap();
                actor.try_send(7).unwrap();
                supervised.try_send(11).unwrap();
                server.try_cast(13).unwrap();
                actor.stop();
                supervised.stop();
                server.stop();
                let results = [
                    actor.join(&root).await.unwrap(),
                    supervised.join(&root).await.unwrap(),
                    server.join(&root).await.unwrap(),
                ];
                for (result, total) in results.into_iter().zip([7, 11, 13]) {
                    assert_eq!(result.total, total);
                    assert!(result.stopped);
                    assert_eq!(result.inherited_token, policy == "required");
                }
                region.close().await.unwrap();
            });
            assert_eq!(factories.load(Ordering::SeqCst), 1);
            assert_eq!(callbacks.load(Ordering::SeqCst), 10);
            assert_becomes_quiescent(&runtime);
        }
    }
}

#[test]
fn managed_server_does_not_widen_a_callers_region_scoped_authority() {
    use crate::gen_server::{GenServerReadiness, GenServerReadyError};
    use crate::supervision::ManagedSupervisorError;
    use crate::types::Outcome;

    for (current_thread, sharded) in MODES {
        let key = AuthKey::from_seed(120);
        let runtime = builder(current_thread, sharded)
            .require_spawn_authorization(key.clone())
            .build()
            .unwrap();
        let factories = Arc::new(AtomicUsize::new(0));
        let callbacks = Arc::new(AtomicUsize::new(0));
        runtime.block_on(async {
            let root = Cx::current().unwrap();
            let caller = root.clone().with_macaroon(token(&key, &root));
            let factory_calls = Arc::clone(&factories);
            let server_callbacks = Arc::clone(&callbacks);
            let mut server = caller
                .spawn_managed_gen_server(
                    move || {
                        factory_calls.fetch_add(1, Ordering::SeqCst);
                        ScopeServiceProbe::new(&server_callbacks)
                    },
                    ManagedGenServerConfig::new(
                        4,
                        SupervisionConfig::default(),
                        Budget::MINIMAL,
                    ),
                )
                .unwrap();
            let reference = server.server_ref();
            let report = server.join(&root).await.unwrap();

            // The caller's token admits the controller in its own region. It
            // cannot grant authority to a distinct managed generation region.
            assert!(matches!(
                &report.supervision.outcome,
                Outcome::Err(ManagedSupervisorError::Spawn(
                    SpawnError::AuthorizationDenied { region, .. }
                )) if *region != root.region_id()
            ));
            assert!(report.server.is_none());
            assert!(report.task_outcome.is_ok());
            assert!(report.supervision.region_outcome.is_some());
            assert!(reference.is_closed());
            assert_eq!(reference.readiness(), GenServerReadiness::Stopped);
            assert!(matches!(
                reference.wait_ready(&root).await,
                Err(GenServerReadyError::Stopped)
            ));
        });
        assert_eq!(factories.load(Ordering::SeqCst), 0);
        assert_eq!(callbacks.load(Ordering::SeqCst), 0);
        assert_eq!(Arc::strong_count(&factories), 1);
        assert_eq!(Arc::strong_count(&callbacks), 1);
        assert_becomes_quiescent(&runtime);
    }
}

#[test]
fn strict_denial_precedes_ids_credits_factories_and_blocking_jobs() {
    for (current_thread, sharded) in MODES {
        let runtime = builder(current_thread, sharded)
            .require_spawn_authorization(AuthKey::from_seed(17))
            .build()
            .unwrap();
        let factories = Arc::new(AtomicUsize::new(0));
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let gateway = cx.spawn_gateway_handle().unwrap();
            let before = gateway.mailbox().allocate_task_id();
            let count = Arc::clone(&factories);
            denied(cx.spawn(move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                async { 1 }
            }));
            let count = Arc::clone(&factories);
            let batch = cx.spawn_batch([move |_: Cx| {
                count.fetch_add(1, Ordering::SeqCst);
                async { 2 }
            }]);
            assert!(matches!(
                batch,
                Err(SpawnBatchError::Spawn(
                    SpawnError::AuthorizationDenied { .. }
                ))
            ));
            let count = Arc::clone(&factories);
            denied(cx.spawn_blocking(move |_| count.fetch_add(1, Ordering::SeqCst)));
            let count = Arc::clone(&factories);
            denied(cx.spawn_blocking_drained(move |_| count.fetch_add(1, Ordering::SeqCst)));
            let scope = cx.scope();
            denied(cx.spawn_in(&scope, |_| async {}));
            {
                let mut state = runtime.inner.state.lock().unwrap();
                let before = state.live_task_count();
                denied(scope.spawn_registered(&mut state, &cx, |_| async {}));
                assert_eq!(state.live_task_count(), before);
            }
            let after = gateway.mailbox().allocate_task_id();
            assert_eq!(
                before.arena_index().generation(),
                after.arena_index().generation()
            );
            assert_eq!(
                before.arena_index().index() + 1,
                after.arena_index().index()
            );
            assert_eq!(cx.pending_spawn_counter_handle().unwrap().count(), 0);
            assert_eq!(factories.load(Ordering::SeqCst), 0);
            denied(runtime.handle().try_spawn(async {}));
            denied(runtime.handle().try_spawn_with_cx(|_| async {}));
            denied(runtime.try_spawn_local(async {}));
        });
        assert_becomes_quiescent(&runtime);
    }
}

#[test]
fn authorized_children_inherit_same_region_authority_and_batch_runs() {
    for (current_thread, sharded) in MODES {
        let key = AuthKey::from_seed(29);
        let runtime = builder(current_thread, sharded)
            .require_spawn_authorization(key.clone())
            .build()
            .unwrap();
        runtime.block_on(async {
            let root = Cx::current().unwrap();
            let cx = root.clone().with_macaroon(token(&key, &root));
            let mut task = cx
                .spawn(|child| async move {
                    let ambient = Cx::current().unwrap();
                    assert_eq!(ambient.task_id(), child.task_id());
                    assert!(ambient.macaroon().is_some());
                    let mut nested = ambient.spawn(|_| async { 42_u32 }).unwrap();
                    nested.join(&child).await.unwrap()
                })
                .unwrap();
            assert_eq!(task.join(&root).await.unwrap(), 42);
            let mut handles = cx
                .spawn_batch((0..4).map(|i| move |_: Cx| async move { i }))
                .unwrap();
            let mut outputs = Vec::new();
            for task in &mut handles {
                outputs.push(task.join(&root).await.unwrap());
            }
            assert_eq!(outputs, [0, 1, 2, 3]);
            assert_eq!(cx.pending_spawn_counter_handle().unwrap().count(), 0);
        });
        assert_becomes_quiescent(&runtime);
    }
}

#[test]
fn private_race_branches_keep_parent_authority_for_nested_work() {
    for (current_thread, sharded) in MODES {
        let key = AuthKey::from_seed(30);
        let runtime = builder(current_thread, sharded)
            .require_spawn_authorization(key.clone())
            .build()
            .unwrap();
        runtime.block_on(async {
            let root = Cx::current().unwrap();
            let parent_region = root.region_id();
            let grant = token(&key, &root)
                .add_caveat(CaveatPredicate::RegionScope(parent_region.as_u64()))
                .add_caveat(CaveatPredicate::ResourceScope(format!(
                    "regions/{}/spawn",
                    parent_region.as_u64()
                )));
            let cx = root.clone().with_macaroon(grant);
            let value = cx
                .race_drained_with(vec![Box::new(move |branch: Cx| {
                    Box::pin(async move {
                        assert_ne!(
                            branch.region_id(),
                            parent_region,
                            "the actual private region was minted"
                        );
                        let mut nested = branch
                            .spawn(|nested| async move {
                                let mut grandchild = nested.spawn(|_| async { 23_u32 }).unwrap();
                                grandchild.join(&nested).await.unwrap()
                            })
                            .unwrap();
                        nested.join(&branch).await.unwrap()
                    })
                })])
                .await
                .unwrap();
            assert_eq!(value, 23);
        });
        assert_becomes_quiescent(&runtime);
    }
}

#[test]
fn strict_caveats_bind_runtime_clock_caller_target_resource_and_budget() {
    for (current_thread, sharded) in MODES {
        let key = AuthKey::from_seed(31);
        let clock = Arc::new(VirtualClock::starting_at(Time::from_millis(100)));
        let runtime = builder(current_thread, sharded)
            .with_timer_driver(TimerDriverHandle::with_virtual_clock(clock))
            .require_spawn_authorization(key.clone())
            .build()
            .unwrap();
        runtime.block_on(async {
            let root = Cx::current().unwrap();
            let valid = token(&key, &root)
                .add_caveat(CaveatPredicate::TimeAfter(90))
                .add_caveat(CaveatPredicate::TimeBefore(200))
                .add_caveat(CaveatPredicate::RegionScope(root.region_id().as_u64()))
                .add_caveat(CaveatPredicate::TaskScope(root.task_id().as_u64()))
                .add_caveat(CaveatPredicate::ResourceScope(format!(
                    "regions/{}/spawn",
                    root.region_id().as_u64()
                )))
                .add_caveat(CaveatPredicate::Custom("operation".into(), "spawn".into()))
                .add_caveat(CaveatPredicate::Custom("poll_quota".into(), "99".into()));
            let cx = root.clone().with_macaroon(valid);
            let scope = cx.scope_with_budget(Budget::INFINITE.with_poll_quota(99));
            let mut task = cx
                .spawn_in(&scope, |child| async move {
                    // The token is inherited, but its original caller-task caveat
                    // cannot authorize this different task's next generation.
                    denied(child.spawn(|_| async {}));
                    7
                })
                .unwrap();
            assert_eq!(task.join(&root).await.unwrap(), 7);
            denied(cx.spawn(|_| async {})); // wrong requested poll quota

            for predicate in [
                CaveatPredicate::TimeBefore(99),
                CaveatPredicate::TimeAfter(101),
                CaveatPredicate::RegionScope(root.region_id().as_u64().wrapping_add(1)),
                CaveatPredicate::TaskScope(root.task_id().as_u64().wrapping_add(1)),
                CaveatPredicate::ResourceScope("regions/another/spawn".into()),
                CaveatPredicate::Custom("operation".into(), "read".into()),
                CaveatPredicate::MaxUses(1),
                CaveatPredicate::RateLimit {
                    max_count: 1,
                    window_secs: 1,
                },
                CaveatPredicate::Custom("unknown".into(), "value".into()),
            ] {
                let denied_cx = root
                    .clone()
                    .with_macaroon(token(&key, &root).add_caveat(predicate));
                denied(denied_cx.spawn(|_| async {}));
            }
            let wrong_key = root
                .clone()
                .with_macaroon(token(&AuthKey::from_seed(32), &root));
            denied(wrong_key.spawn(|_| async {}));
            let wrong_target = root.clone().with_macaroon(MacaroonToken::mint(
                &key,
                "another-operation",
                "native-test",
            ));
            denied(wrong_target.spawn(|_| async {}));
            let discharge_required =
                root.clone()
                    .with_macaroon(token(&key, &root).add_third_party_caveat(
                        "issuer",
                        "approval",
                        &AuthKey::from_seed(33),
                    ));
            denied(discharge_required.spawn(|_| async {}));
        });
        assert_becomes_quiescent(&runtime);
    }
}

#[test]
fn a_child_region_requires_its_own_capability_and_real_finalizers_still_run() {
    for (current_thread, sharded) in MODES {
        let key = AuthKey::from_seed(41);
        let runtime = builder(current_thread, sharded)
            .require_spawn_authorization(key.clone())
            .build()
            .unwrap();
        let finalized = Arc::new(AtomicUsize::new(0));
        runtime.block_on(async {
            let root = Cx::current().unwrap();
            let parent = root.clone().with_macaroon(token(&key, &root));
            let child = parent
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let region_cx = child.cx();
            denied(region_cx.spawn(|_| async {}));
            let authorized = region_cx.clone().with_macaroon(token(&key, region_cx));
            let mut task = authorized.spawn(|_| async { 12 }).unwrap();
            assert_eq!(task.join(&root).await.unwrap(), 12);
            let finalized = Arc::clone(&finalized);
            assert!(
                runtime
                    .inner
                    .state
                    .lock()
                    .unwrap()
                    .register_async_finalizer(child.region_id(), async move {
                        let cleanup = Cx::current().expect("real finalizer context");
                        assert!(cleanup.inner.read().budget_deadline_exempt);
                        // Cleanup infrastructure does not manufacture caller authority.
                        denied(cleanup.spawn(|_| async {}));
                        finalized.fetch_add(1, Ordering::SeqCst);
                    })
            );
            child.close().await.unwrap();
        });
        assert_eq!(finalized.load(Ordering::SeqCst), 1);
        assert_becomes_quiescent(&runtime);
    }
}

#[test]
fn local_spawns_require_authority_and_preserve_non_send_capture() {
    for sharded in [false, true] {
        let key = AuthKey::from_seed(51);
        let runtime = builder(true, sharded)
            .require_spawn_authorization(key.clone())
            .build()
            .unwrap();
        runtime.block_on(async {
            let root = Cx::current().unwrap();
            denied(root.spawn_local(|_| async {}));
            let cx = root.clone().with_macaroon(token(&key, &root));
            let value = Rc::new(Cell::new(0));
            let capture = Rc::clone(&value);
            let mut task = cx
                .spawn_local(move |_| async move {
                    capture.set(19);
                    19
                })
                .unwrap();
            assert_eq!(task.join(&root).await.unwrap(), 19);
            assert_eq!(value.get(), 19);
        });
        assert_becomes_quiescent(&runtime);
    }
}

#[test]
fn queued_send_and_local_spawns_recheck_expiry_before_factory_or_task_mint() {
    for sharded in [false, true] {
        for local in [false, true] {
            let key = AuthKey::from_seed(61);
            let clock = Arc::new(VirtualClock::starting_at(Time::from_millis(100)));
            let runtime = builder(true, sharded)
                .with_timer_driver(TimerDriverHandle::with_virtual_clock(Arc::clone(&clock)))
                .require_spawn_authorization(key.clone())
                .build()
                .unwrap();
            let factories = Arc::new(AtomicUsize::new(0));
            runtime.block_on(async {
                let root = Cx::current().unwrap();
                let cx = root
                    .clone()
                    .with_macaroon(token(&key, &root).add_caveat(CaveatPredicate::TimeBefore(101)));
                let count = Arc::clone(&factories);
                let factory = move |_: Cx| {
                    count.fetch_add(1, Ordering::SeqCst);
                    async { 1 }
                };
                let mut task = if local {
                    cx.spawn_local(factory)
                } else {
                    cx.spawn(factory)
                }
                .unwrap();
                assert_eq!(
                    cx.pending_spawn_counter_handle().unwrap().count(),
                    1,
                    "caller still owns the only worker, so the request is queued"
                );
                clock.advance_to(Time::from_millis(102));
                let Err(JoinError::Cancelled(reason)) = task.join(&root).await else {
                    panic!("expired queued request must fail admission");
                };
                assert!(
                    reason
                        .message
                        .as_deref()
                        .is_some_and(|message| message.contains("authorization denied"))
                );
                assert_eq!(factories.load(Ordering::SeqCst), 0);
                assert_eq!(cx.pending_spawn_counter_handle().unwrap().count(), 0);
            });
            assert_becomes_quiescent(&runtime);
        }
    }
}

/// bi2462.241: a refusal names its rule, so that a revoked token can be told from an expired one.
fn refused_by<T>(result: Result<T, SpawnError>, rule: &str) {
    let Err(SpawnError::AuthorizationDenied { cx_id, .. }) = result else {
        panic!("the spawn must be refused");
    };
    assert!(
        cx_id.ends_with(&format!(", refused by: {rule}")),
        "{cx_id}, not {rule}"
    );
}

/// The same for a request that was refused at admission.
fn refused_at_admission<T>(result: Result<T, JoinError>, rule: &str) {
    let Err(JoinError::Cancelled(reason)) = result else {
        panic!("the queued request must fail admission");
    };
    let message = reason.message.unwrap_or_default();
    assert!(
        message.contains(&format!("refused by: {rule})")),
        "{message}, not {rule}"
    );
}

/// Two children of one token that can be revoked one by one.
fn siblings(key: &AuthKey, cx: &Cx) -> [Cx; 2] {
    let holder = cx.clone().with_macaroon(token(key, cx));
    [(); 2].map(|()| holder.attenuate_delegation().unwrap())
}

#[test]
fn a_revoked_token_starts_no_task_and_ends_none() {
    for (current_thread, sharded) in MODES {
        let key = AuthKey::from_seed(62);
        let revocations = RevocationSet::issuer(RevocationLimits::default());
        let runtime = builder(current_thread, sharded)
            .require_spawn_authorization(key.clone())
            .with_spawn_revocations(revocations.clone())
            .build()
            .unwrap();
        let factories = Arc::new(AtomicUsize::new(0));
        runtime.block_on(async {
            let root = Cx::current().unwrap();
            let [parent, sibling] = siblings(&key, &root);
            let child = parent.attenuate_delegation().unwrap();
            let (started, mut has_started) = oneshot::channel();
            let (release, mut released) = oneshot::channel();
            let mut running = child
                .spawn(move |cx| async move {
                    started.send(&cx, ()).unwrap();
                    released.recv(&cx).await.unwrap();
                    // It goes on, but its token starts nothing more.
                    refused_by(cx.spawn(|_| async {}), "revoked");
                    7
                })
                .unwrap();
            has_started.recv(&root).await.unwrap();

            revocations
                .revoke(&key, parent.macaroon().unwrap())
                .unwrap();
            for cx in [&parent, &child] {
                let count = Arc::clone(&factories);
                let task = cx.spawn(move |_| {
                    count.fetch_add(1, Ordering::SeqCst);
                    async {}
                });
                refused_by(task, "revoked");
                let count = Arc::clone(&factories);
                let job = cx.spawn_blocking(move |_| count.fetch_add(1, Ordering::SeqCst));
                refused_by(job, "revoked");
            }
            let mut other = sibling.spawn(|_| async { 5 }).unwrap();
            assert_eq!(other.join(&root).await.unwrap(), 5);
            release.send(&root, ()).unwrap();
            assert_eq!(running.join(&root).await.unwrap(), 7);
        });
        assert_eq!(factories.load(Ordering::SeqCst), 0);
        assert_becomes_quiescent(&runtime);
    }
}

#[test]
fn a_token_that_is_revoked_while_its_spawn_is_queued_is_refused_at_admission() {
    for sharded in [false, true] {
        for local in [false, true] {
            let key = AuthKey::from_seed(63);
            let revocations = RevocationSet::issuer(RevocationLimits::default());
            let runtime = builder(true, sharded)
                .require_spawn_authorization(key.clone())
                .with_spawn_revocations(revocations.clone())
                .build()
                .unwrap();
            let factories = Arc::new(AtomicUsize::new(0));
            runtime.block_on(async {
                let root = Cx::current().unwrap();
                let [parent, sibling] = siblings(&key, &root);
                let child = parent.attenuate_delegation().unwrap();
                let [mut refused, mut admitted] = [&child, &sibling].map(|cx| {
                    let count = Arc::clone(&factories);
                    let factory = move |_: Cx| {
                        count.fetch_add(1, Ordering::SeqCst);
                        async { 1 }
                    };
                    let task = if local {
                        cx.spawn_local(factory)
                    } else {
                        cx.spawn(factory)
                    };
                    task.unwrap()
                });
                assert_eq!(
                    root.pending_spawn_counter_handle().unwrap().count(),
                    2,
                    "caller still owns the only worker, so the requests are queued"
                );
                revocations
                    .revoke(&key, parent.macaroon().unwrap())
                    .unwrap();
                refused_at_admission(refused.join(&root).await, "revoked");
                assert_eq!(admitted.join(&root).await.unwrap(), 1);
                assert_eq!(factories.load(Ordering::SeqCst), 1);
                assert_eq!(root.pending_spawn_counter_handle().unwrap().count(), 0);
            });
            assert_becomes_quiescent(&runtime);
        }
    }
}

#[test]
fn a_runtime_that_hears_nothing_from_the_issuer_starts_nothing() {
    for sharded in [false, true] {
        let key = AuthKey::from_seed(64);
        let issuer = RevocationSet::issuer(RevocationLimits::default());
        let follower = RevocationSet::follower(
            key.clone(),
            Duration::from_millis(50),
            RevocationLimits::default(),
        );
        let clock = Arc::new(VirtualClock::starting_at(Time::from_millis(100)));
        let runtime = builder(true, sharded)
            .with_timer_driver(TimerDriverHandle::with_virtual_clock(Arc::clone(&clock)))
            .require_spawn_authorization(key.clone())
            .with_spawn_revocations(follower.clone())
            .build()
            .unwrap();
        runtime.block_on(async {
            let root = Cx::current().unwrap();
            let cx = root.clone().with_macaroon(token(&key, &root));
            refused_by(cx.spawn(|_| async {}), "stale revocations");

            let epoch = issuer.sign_epoch(&key, 7_000).unwrap();
            let now = RevocationClocks {
                issuer_ms: 7_000,
                verifier_ms: root.now().as_millis(),
            };
            assert_eq!(now.verifier_ms, 100);
            follower.accept_epoch(&epoch, now).unwrap();
            clock.advance_to(Time::from_millis(150));
            let mut in_time = cx.spawn(|_| async { 3 }).unwrap();
            assert_eq!(in_time.join(&root).await.unwrap(), 3);
            let mut queued = cx.spawn(|_| async { 4 }).unwrap();
            clock.advance_to(Time::from_millis(151));
            refused_at_admission(queued.join(&root).await, "stale revocations");
            refused_by(cx.spawn(|_| async {}), "stale revocations");
        });
        assert_becomes_quiescent(&runtime);
    }
}

#[test]
fn a_builder_takes_revocations_only_with_a_key_that_asks_them() {
    let key = AuthKey::from_seed(65);
    let revocations = RevocationSet::issuer(RevocationLimits::default());
    let new = || RuntimeBuilder::current_thread().with_spawn_revocations(revocations.clone());
    let error = new().build().err().expect("nothing would ask the set");
    assert!(
        error.to_string().contains("require_spawn_authorization"),
        "{error}"
    );

    let runtime = new()
        .require_spawn_authorization(key.clone())
        .disable_spawn_authorization()
        .build()
        .unwrap();
    runtime.block_on(async {
        let root = Cx::current().unwrap();
        let mut task = root.spawn(|_| async { 5 }).unwrap();
        assert_eq!(task.join(&root).await.unwrap(), 5);
    });

    // The older key has a check of its own. It gets the set, and `Cx::spawn` goes on without.
    let runtime = new()
        .with_spawn_authorization_key(key.clone())
        .build()
        .unwrap();
    runtime.block_on(async {
        let root = Cx::current().unwrap();
        let cx = root.clone().with_macaroon(token(&key, &root));
        revocations.revoke(&key, cx.macaroon().unwrap()).unwrap();
        let mut state = runtime.inner.state.lock().unwrap();
        let task = state.create_task_with_auth(&cx, root.region_id(), Budget::INFINITE, async {});
        drop(state);
        refused_by(task, "revoked");
        let mut task = cx.spawn(|_| async { 6 }).unwrap();
        assert_eq!(task.join(&root).await.unwrap(), 6);
    });
    assert_becomes_quiescent(&runtime);
}

#[test]
fn legacy_key_setting_and_explicit_disable_preserve_existing_spawns() {
    let key = AuthKey::from_seed(71);
    for builder in [
        RuntimeBuilder::current_thread().with_spawn_authorization_key(key.clone()),
        RuntimeBuilder::current_thread()
            .require_spawn_authorization(key.clone())
            .disable_spawn_authorization(),
    ] {
        let runtime = builder.build().unwrap();
        runtime.block_on(async {
            let root = Cx::current().unwrap();
            let mut task = root.spawn(|_| async { 5 }).unwrap();
            assert_eq!(task.join(&root).await.unwrap(), 5);
            assert_eq!(runtime.handle().try_spawn(async { 6 }).unwrap().await, 6);
        });
        assert_becomes_quiescent(&runtime);
    }
    // Legacy configuration does not silently replace the separately selected
    // strict key; the last explicit strict selection wins.
    let final_key = AuthKey::from_seed(73);
    let runtime = RuntimeBuilder::current_thread()
        .require_spawn_authorization(AuthKey::from_seed(72))
        .require_spawn_authorization(final_key.clone())
        .with_spawn_authorization_key(key.clone())
        .build()
        .unwrap();
    runtime.block_on(async {
        let root = Cx::current().unwrap();
        denied(
            root.clone()
                .with_macaroon(token(&key, &root))
                .spawn(|_| async {}),
        );
        let authorized = root.clone().with_macaroon(token(&final_key, &root));
        let mut task = authorized.spawn(|_| async { 8 }).unwrap();
        assert_eq!(task.join(&root).await.unwrap(), 8);
    });
    assert_becomes_quiescent(&runtime);
}

#[test]
fn strict_policy_is_installed_before_native_thread_start_callbacks() {
    let (results_tx, results_rx) = mpsc::channel();
    let runtime = RuntimeBuilder::multi_thread()
        .worker_threads(2)
        .blocking_threads(0, 0)
        .require_spawn_authorization(AuthKey::from_seed(81))
        .on_thread_start(move || {
            let handle =
                Runtime::current_handle().expect("worker installs runtime handle before hook");
            results_tx
                .send(matches!(
                    handle.try_spawn(async {}),
                    Err(SpawnError::AuthorizationDenied { .. })
                ))
                .unwrap();
        })
        .build()
        .unwrap();
    for _ in 0..2 {
        assert!(
            results_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            "on_thread_start must not observe an unprotected runtime"
        );
    }
    assert_becomes_quiescent(&runtime);
}
