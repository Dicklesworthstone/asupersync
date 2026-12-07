use super::*;

fn counted_worker(starts: Arc<AtomicUsize>) -> impl ManagedChildFactory<&'static str> {
    move |cx: Cx, generation: ManagedGeneration| {
        starts.fetch_add(1, Ordering::SeqCst);
        parked(cx, generation)
    }
}

fn parked_tree(starts: Arc<AtomicUsize>) -> ManagedSupervisor<&'static str> {
    fn legacy_must_not_run(
        _: &crate::cx::Scope<'static, crate::types::policy::FailFast>,
        _: &mut crate::runtime::RuntimeState,
        _: &Cx,
    ) -> Result<TaskId, SpawnError> {
        panic!("replacement must use its managed binding")
    }

    SupervisorBuilder::new("replacement-tree")
        .with_restart_policy(RestartPolicy::OneForOne)
        .child(ChildSpec::new("managed", legacy_must_not_run).with_start_immediately(true))
        .compile()
        .unwrap()
        .bind_managed(
            vec![ManagedChildBinding::new(
                "managed",
                ManagedRestartMode::Temporary,
                counted_worker(starts),
            )],
            SupervisionConfig::new(0, Duration::from_secs(60))
                .with_restart_policy(RestartPolicy::OneForOne)
                .with_backoff(BackoffStrategy::None),
        )
        .unwrap()
}

fn gated_worker(
    cleanup: Arc<Gate>,
    entered: Arc<AtomicBool>,
    drained: Arc<AtomicBool>,
) -> impl ManagedChildFactory<&'static str> {
    move |cx: Cx, _: ManagedGeneration| {
        let cleanup = Arc::clone(&cleanup);
        let entered = Arc::clone(&entered);
        let drained = Arc::clone(&drained);
        async move {
            entered.store(true, Ordering::Release);
            cx.cancelled().await;
            cleanup.wait().await;
            drained.store(true, Ordering::Release);
            Outcome::Cancelled(cx.cancel_reason().unwrap())
        }
    }
}

async fn start_gated(
    client: &DynamicSupervisorClient<&'static str>,
    cx: &Cx,
    name: &'static str,
) -> (DynamicChildId, Arc<Gate>, Arc<AtomicBool>) {
    let cleanup = Arc::new(Gate::default());
    let entered = Arc::new(AtomicBool::new(false));
    let drained = Arc::new(AtomicBool::new(false));
    let id = client
        .start_worker(
            cx,
            name,
            config(),
            gated_worker(
                Arc::clone(&cleanup),
                Arc::clone(&entered),
                Arc::clone(&drained),
            ),
        )
        .await
        .unwrap();
    eventually(|| entered.load(Ordering::Acquire)).await;
    (id, cleanup, drained)
}

fn poll_pending<F: Future>(future: Pin<&mut F>) {
    assert!(
        future
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
}

fn domain_result(completion: DynamicChildCompletion<&'static str>, expected: &'static str) {
    assert!(completion.close.is_ok());
    let managed = completion.supervisor.unwrap();
    assert_eq!(managed.started, managed.joined);
    assert_eq!(managed.children.len(), 1);
    assert!(matches!(managed.children[0].outcome, Outcome::Err(error) if error == expected));
}

#[test]
fn replacement_admits_a_managed_tree_at_full_capacity_and_fences_the_old_identity() {
    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(1, 4))
            .unwrap();
        let client = service.client();
        let old = client
            .start_worker(&cx, "worker", config(), parked)
            .await
            .unwrap();
        assert!(matches!(
            client.start_worker(&cx, "other", config(), parked).await,
            Err(DynamicControlError::Child(error))
                if matches!(&*error, DynamicSupervisorError::Capacity)
        ));

        let starts = Arc::new(AtomicUsize::new(0));
        let replacement = client
            .replace_child(&cx, &old, parked_tree(Arc::clone(&starts)))
            .await
            .unwrap();
        assert_eq!(replacement.previous.id, old);
        stopped(replacement.previous);
        let current = replacement.replacement.unwrap();
        assert_eq!(current.name(), old.name());
        assert_eq!(current.owner_region(), old.owner_region());
        assert!(current.generation() > old.generation());
        assert_ne!(current.region_id(), old.region_id());
        assert_eq!(client.children()[0].id, current);
        eventually(|| starts.load(Ordering::SeqCst) == 1).await;
        assert!(matches!(
            client.request_stop(&old),
            Err(DynamicControlError::StaleChild)
        ));
        assert!(matches!(
            client.wait_child(&cx, &old).await,
            Err(DynamicControlError::StaleChild)
        ));
        let refused_starts = Arc::new(AtomicUsize::new(0));
        assert!(matches!(
            client
                .replace_worker(
                    &cx,
                    &old,
                    config(),
                    counted_worker(Arc::clone(&refused_starts)),
                )
                .await,
            Err(DynamicControlError::StaleChild)
        ));
        assert_eq!(refused_starts.load(Ordering::SeqCst), 0);
        stopped(client.terminate_child(&cx, &current).await.unwrap());
        report(service.shutdown().await);
    });
}

#[test]
fn replacement_drains_before_factory_entry_without_blocking_an_unrelated_child() {
    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(2, 8))
            .unwrap();
        let client = service.client();
        let (old, cleanup, drained) = start_gated(&client, &cx, "worker").await;
        let starts = Arc::new(AtomicUsize::new(0));
        let observed_starts = Arc::clone(&starts);
        let observed_drain = Arc::clone(&drained);
        let mut replacing = Box::pin(client.replace_worker(
            &cx,
            &old,
            config(),
            move |cx: Cx, generation: ManagedGeneration| {
                assert!(
                    observed_drain.load(Ordering::Acquire),
                    "successor factory ran before old cleanup returned"
                );
                observed_starts.fetch_add(1, Ordering::SeqCst);
                parked(cx, generation)
            },
        ));
        poll_pending(replacing.as_mut());
        eventually(|| cleanup.entered.load(Ordering::Acquire)).await;
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        assert!(matches!(
            client.wait_child(&cx, &old).await,
            Err(DynamicControlError::ReplacementPending)
        ));
        assert!(matches!(
            client.replace_worker(&cx, &old, config(), parked).await,
            Err(DynamicControlError::ReplacementPending)
        ));
        assert!(matches!(
            client.start_worker(&cx, "worker", config(), parked).await,
            Err(DynamicControlError::Child(error))
                if matches!(&*error, DynamicSupervisorError::DuplicateName)
        ));
        let other = client
            .start_worker(
                &cx,
                "other",
                config(),
                |_: Cx, _: ManagedGeneration| async { Outcome::Err("unrelated result") },
            )
            .await
            .unwrap();
        domain_result(
            client.wait_child(&cx, &other).await.unwrap(),
            "unrelated result",
        );
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        assert!(!drained.load(Ordering::Acquire));

        cleanup.open();
        let replacement = replacing.await.unwrap();
        assert_eq!(replacement.previous.id, old);
        stopped(replacement.previous);
        let current = replacement.replacement.unwrap();
        eventually(|| starts.load(Ordering::SeqCst) == 1).await;
        stopped(client.terminate_child(&cx, &current).await.unwrap());
        report(service.shutdown().await);
    });
}

#[test]
fn replacement_abandonment_before_claim_leaves_the_old_worker_running() {
    for case in 0..3 {
        run_case(move |cx| async move {
            let service = cx
                .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(1, 1))
                .unwrap();
            let client = service.client();
            let (old, cleanup, drained) = start_gated(&client, &cx, "worker").await;
            let starts = Arc::new(AtomicUsize::new(0));
            let caller = Cx::for_testing();
            let mut replacing = Box::pin(client.replace_worker(
                &caller,
                &old,
                config(),
                counted_worker(Arc::clone(&starts)),
            ));
            if case != 0 {
                poll_pending(replacing.as_mut());
                assert_eq!(client.outstanding_requests(), 1);
            }
            if case == 2 {
                caller.set_cancel_requested(true);
                assert!(matches!(
                    replacing.as_mut().await,
                    Err(DynamicControlError::Cancelled(_))
                ));
            }
            // No scheduler turn between submission and drop/cancellation.
            drop(replacing);
            eventually(|| client.outstanding_requests() == 0).await;
            client.ready(&cx).await.unwrap();
            assert_eq!(client.children()[0].id, old);
            assert_eq!(starts.load(Ordering::SeqCst), 0);
            assert!(!cleanup.entered.load(Ordering::Acquire));
            assert!(!drained.load(Ordering::Acquire));
            cleanup.open();
            stopped(client.terminate_child(&cx, &old).await.unwrap());
            report(service.shutdown().await);
        });
    }
}

#[test]
fn claimed_replacement_recovers_after_observer_drop_or_cancellation_at_one_request_capacity() {
    for cancel in [false, true] {
        run_case(move |cx| async move {
            let service = cx
                .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(1, 1))
                .unwrap();
            let client = service.client();
            let (old, cleanup, _) = start_gated(&client, &cx, "worker").await;
            let starts = Arc::new(AtomicUsize::new(0));
            let caller = Cx::for_testing();
            let mut replacing = Box::pin(client.replace_worker(
                &caller,
                &old,
                config(),
                counted_worker(Arc::clone(&starts)),
            ));
            poll_pending(replacing.as_mut());
            eventually(|| cleanup.entered.load(Ordering::Acquire)).await;
            if cancel {
                caller.set_cancel_requested(true);
                assert!(matches!(
                    replacing.as_mut().await,
                    Err(DynamicControlError::Cancelled(_))
                ));
            }
            drop(replacing);
            // The drain is still blocked. Its original request must release the
            // only credit needed to observe the retained replacement operation.
            eventually(|| client.outstanding_requests() == 0).await;
            let mut recovered = Box::pin(client.wait_replacement(&cx, &old));
            poll_pending(recovered.as_mut());
            assert_eq!(client.outstanding_requests(), 1);
            assert_eq!(starts.load(Ordering::SeqCst), 0);
            cleanup.open();
            let replacement = recovered.await.unwrap();
            assert_eq!(replacement.previous.id, old);
            stopped(replacement.previous);
            let current = replacement.replacement.unwrap();
            eventually(|| starts.load(Ordering::SeqCst) == 1).await;
            assert_eq!(client.children()[0].id, current);
            assert!(matches!(
                client.wait_replacement(&cx, &old).await,
                Err(DynamicControlError::StaleChild)
            ));
            stopped(client.terminate_child(&cx, &current).await.unwrap());
            report(service.shutdown().await);
        });
    }
}

#[test]
fn completed_successor_cannot_release_the_unconsumed_predecessor_receipt_reservation() {
    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(1, 3))
            .unwrap();
        let client = service.client();
        let (old, cleanup, _) = start_gated(&client, &cx, "worker").await;
        let mut replacing = Box::pin(client.replace_worker(
            &cx,
            &old,
            config(),
            |_: Cx, _: ManagedGeneration| async { Outcome::Err("successor result") },
        ));
        poll_pending(replacing.as_mut());
        eventually(|| cleanup.entered.load(Ordering::Acquire)).await;
        drop(replacing);
        cleanup.open();
        eventually(|| client.children().iter().any(|child| child.id != old)).await;
        let current = client.children()[0].id.clone();
        assert!(matches!(
            client.replace_worker(&cx, &current, config(), parked).await,
            Err(DynamicControlError::ReplacementPending)
        ));
        domain_result(
            client.wait_child(&cx, &current).await.unwrap(),
            "successor result",
        );
        assert!(matches!(
            client.start_worker(&cx, "worker", config(), parked).await,
            Err(DynamicControlError::Child(error))
                if matches!(&*error, DynamicSupervisorError::DuplicateName)
        ));
        assert!(matches!(
            client.start_worker(&cx, "other", config(), parked).await,
            Err(DynamicControlError::Child(error))
                if matches!(&*error, DynamicSupervisorError::Capacity)
        ));
        let replacement = client.wait_replacement(&cx, &old).await.unwrap();
        assert_eq!(replacement.previous.id, old);
        stopped(replacement.previous);
        assert_eq!(replacement.replacement.unwrap(), current);
        let next = client
            .start_worker(&cx, "worker", config(), parked)
            .await
            .unwrap();
        assert!(next.generation() > current.generation());
        stopped(client.terminate_child(&cx, &next).await.unwrap());
        report(service.shutdown().await);
    });
}

#[test]
fn concurrent_wait_and_replacement_deliver_the_predecessor_result_exactly_once() {
    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(1, 4))
            .unwrap();
        let client = service.client();
        let old = client
            .start_worker(
                &cx,
                "worker",
                config(),
                |_: Cx, _: ManagedGeneration| async { Outcome::Err("previous result") },
            )
            .await
            .unwrap();
        eventually(|| {
            client
                .children()
                .iter()
                .any(|child| child.state == DynamicServiceChildState::Completed)
        })
        .await;
        let mut waiting = Box::pin(client.wait_child(&cx, &old));
        let mut replacing = Box::pin(client.replace_worker(&cx, &old, config(), parked));
        poll_pending(waiting.as_mut());
        poll_pending(replacing.as_mut());
        let waited = waiting.await;
        let replaced = replacing.await;
        match (waited, replaced) {
            (Ok(previous), Err(DynamicControlError::StaleChild)) => {
                assert_eq!(previous.id, old);
                domain_result(previous, "previous result");
            }
            (
                Err(DynamicControlError::StaleChild | DynamicControlError::ReplacementPending),
                Ok(replacement),
            ) => {
                assert_eq!(replacement.previous.id, old);
                domain_result(replacement.previous, "previous result");
                let current = replacement.replacement.unwrap();
                stopped(client.terminate_child(&cx, &current).await.unwrap());
            }
            results => panic!("old completion must have exactly one owner: {results:?}"),
        }
        report(service.shutdown().await);
    });
}

#[test]
fn shutdown_during_replacement_drain_prevents_successor_entry_and_retains_the_old_report() {
    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(1, 1))
            .unwrap();
        let client = service.client();
        let (old, cleanup, _) = start_gated(&client, &cx, "worker").await;
        let starts = Arc::new(AtomicUsize::new(0));
        let mut replacing = Box::pin(client.replace_worker(
            &cx,
            &old,
            config(),
            counted_worker(Arc::clone(&starts)),
        ));
        poll_pending(replacing.as_mut());
        eventually(|| cleanup.entered.load(Ordering::Acquire)).await;
        drop(replacing);
        service.request_shutdown();
        cleanup.open();
        let exit = service.join().await;
        assert!(matches!(
            exit.task_outcome,
            Ok(()) | Err(JoinError::Cancelled(_))
        ));
        let mut shutdown = exit.report.unwrap().unwrap();
        assert!(shutdown.close.is_ok());
        assert_eq!(shutdown.children.len(), 1);
        let previous = shutdown.children.pop().unwrap();
        assert_eq!(previous.id, old);
        stopped(previous);
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        assert!(client.is_closed());
        assert_eq!(client.outstanding_requests(), 0);
    });
}

#[test]
fn abandoning_a_predecessor_start_receipt_cannot_stop_or_forget_its_successor() {
    for abandon_during_drain in [false, true] {
        run_case(move |cx| async move {
            let service = cx
                .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(1, 4))
                .unwrap();
            let client = service.client();
            client.ready(&cx).await.unwrap();
            let cleanup = Arc::new(Gate::default());
            let entered = Arc::new(AtomicBool::new(false));
            let drained = Arc::new(AtomicBool::new(false));
            let mut original_admission = Some(Box::pin(client.start_worker(
                &cx,
                "worker",
                config(),
                gated_worker(
                    Arc::clone(&cleanup),
                    Arc::clone(&entered),
                    Arc::clone(&drained),
                ),
            )));
            poll_pending(original_admission.as_mut().unwrap().as_mut());
            eventually(|| entered.load(Ordering::Acquire)).await;
            // Another client can observe this exact ID without accepting the
            // original start response, whose abandonment cleanup is still armed.
            let other = client.clone();
            let old = other.children()[0].id.clone();
            let starts = Arc::new(AtomicUsize::new(0));
            let mut replacing = Box::pin(other.replace_worker(
                &cx,
                &old,
                config(),
                counted_worker(Arc::clone(&starts)),
            ));
            poll_pending(replacing.as_mut());
            eventually(|| cleanup.entered.load(Ordering::Acquire)).await;
            if abandon_during_drain {
                drop(original_admission.take());
                eventually(|| client.outstanding_requests() == 1).await;
            }
            cleanup.open();
            let replacement = replacing.await.unwrap();
            assert_eq!(replacement.previous.id, old);
            stopped(replacement.previous);
            let current = replacement.replacement.unwrap();
            eventually(|| starts.load(Ordering::SeqCst) == 1).await;
            drop(original_admission.take());
            eventually(|| client.outstanding_requests() == 0).await;
            assert_eq!(client.children()[0].id, current);
            // This join also checks that forgotten-start cleanup for the old
            // identity cannot silently consume the successor's eventual result.
            stopped(client.terminate_child(&cx, &current).await.unwrap());
            report(service.shutdown().await);
        });
    }
}

#[test]
fn initial_and_replacement_factories_retire_once_after_their_actual_drain() {
    #[derive(Default)]
    struct Probe {
        starts: AtomicUsize,
        entered: AtomicBool,
        drained: AtomicBool,
        retired: AtomicUsize,
        cleanup: Gate,
    }

    struct Factory(Arc<Probe>);

    impl ManagedChildFactory<&'static str> for Factory {
        fn start(&self, cx: Cx, _: ManagedGeneration) -> ManagedChildFuture<&'static str> {
            self.0.starts.fetch_add(1, Ordering::SeqCst);
            let probe = Arc::clone(&self.0);
            Box::pin(async move {
                probe.entered.store(true, Ordering::Release);
                cx.cancelled().await;
                probe.cleanup.wait().await;
                probe.drained.store(true, Ordering::Release);
                Outcome::Cancelled(cx.cancel_reason().unwrap())
            })
        }

        fn retired(&self) {
            assert!(
                self.0.drained.load(Ordering::Acquire),
                "factory retirement preceded its running generation's cleanup"
            );
            assert_eq!(self.0.retired.fetch_add(1, Ordering::SeqCst), 0);
        }
    }

    run_case(|cx| async move {
        let service = cx
            .spawn_dynamic_supervisor_service::<&'static str>(DynamicServiceConfig::new(1, 4))
            .unwrap();
        let client = service.client();
        let first = Arc::new(Probe::default());
        let second = Arc::new(Probe::default());
        let old = client
            .start_worker(&cx, "worker", config(), Factory(Arc::clone(&first)))
            .await
            .unwrap();
        eventually(|| first.entered.load(Ordering::Acquire)).await;
        assert_eq!(first.starts.load(Ordering::SeqCst), 1);
        assert_eq!(first.retired.load(Ordering::SeqCst), 0);
        let mut replacing =
            Box::pin(client.replace_worker(&cx, &old, config(), Factory(Arc::clone(&second))));
        poll_pending(replacing.as_mut());
        eventually(|| first.cleanup.entered.load(Ordering::Acquire)).await;
        assert_eq!(first.retired.load(Ordering::SeqCst), 0);
        assert_eq!(second.starts.load(Ordering::SeqCst), 0);
        assert_eq!(second.retired.load(Ordering::SeqCst), 0);
        first.cleanup.open();
        let replacement = replacing.await.unwrap();
        assert_eq!(replacement.previous.id, old);
        stopped(replacement.previous);
        assert!(first.drained.load(Ordering::Acquire));
        assert_eq!(first.retired.load(Ordering::SeqCst), 1);
        let current = replacement.replacement.unwrap();
        eventually(|| second.entered.load(Ordering::Acquire)).await;
        assert_eq!(second.starts.load(Ordering::SeqCst), 1);
        assert_eq!(second.retired.load(Ordering::SeqCst), 0);
        let mut terminating = Box::pin(client.terminate_child(&cx, &current));
        poll_pending(terminating.as_mut());
        eventually(|| second.cleanup.entered.load(Ordering::Acquire)).await;
        assert_eq!(second.retired.load(Ordering::SeqCst), 0);
        second.cleanup.open();
        stopped(terminating.await.unwrap());
        assert!(second.drained.load(Ordering::Acquire));
        assert_eq!(second.retired.load(Ordering::SeqCst), 1);
        report(service.shutdown().await);
        assert_eq!(first.starts.load(Ordering::SeqCst), 1);
        assert_eq!(second.starts.load(Ordering::SeqCst), 1);
        assert_eq!(first.retired.load(Ordering::SeqCst), 1);
        assert_eq!(second.retired.load(Ordering::SeqCst), 1);
    });
}
