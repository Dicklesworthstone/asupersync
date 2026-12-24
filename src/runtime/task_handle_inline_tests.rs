#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::expect_fun_call,
    clippy::map_unwrap_or,
    clippy::cast_possible_wrap,
    clippy::future_not_send
)]
use super::*;
use crate::cx::cap;
use crate::test_utils::init_test_logging;
use crate::types::{Budget, CancelKind, Time};
use crate::util::ArenaIndex;
use serde_json::{Value, json};
use std::future::Future;
use std::task::{Context, Poll, Waker};

fn init_test(name: &str) {
    init_test_logging();
    crate::test_phase!(name);
}

fn test_cx() -> Cx<cap::All> {
    Cx::for_testing()
}

fn block_on<F: Future>(f: F) -> F::Output {
    let waker = std::task::Waker::noop().clone();
    let mut cx = Context::from_waker(&waker);
    let mut pinned = Box::pin(f);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

fn task_handle_snapshot<T>(handle: &TaskHandle<T>) -> Value {
    json!({
        "task_id": handle.task_id(),
        "is_finished": handle.is_finished(),
        "terminal_consumed": handle.terminal_consumed_for_test(),
    })
}

fn scrub_task_handle_ids(value: Value) -> Value {
    let mut scrubbed = value;

    if let Some(task_id) = scrubbed.pointer_mut("/pending/task_id") {
        *task_id = json!("[TASK_ID]");
    }

    if let Some(task_id) = scrubbed.pointer_mut("/consumed/task_id") {
        *task_id = json!("[TASK_ID]");
    }

    scrubbed
}

#[test]
fn spawn_completion_policy_distinguishes_acknowledgement_and_dominance() {
    let reason = CancelReason::user("abort");

    assert_eq!(
        classify_spawn_completion(
            SpawnCompletionPolicy::PreserveAcknowledgedCancellationResult,
            false,
            true,
            true,
            Some(reason.clone()),
            7_u8,
        ),
        Ok(7),
        "ordinary completion keeps the result of acknowledged cancellation",
    );
    assert!(matches!(
        classify_spawn_completion(
            SpawnCompletionPolicy::PreserveAcknowledgedCancellationResult,
            false,
            false,
            true,
            Some(reason.clone()),
            7_u8,
        ),
        Err(JoinError::Cancelled(_))
    ));
    assert!(matches!(
        classify_spawn_completion(
            SpawnCompletionPolicy::PreserveAcknowledgedCancellationResult,
            true,
            true,
            true,
            Some(reason.clone()),
            7_u8,
        ),
        Err(JoinError::Cancelled(_))
    ));
    assert!(matches!(
        classify_spawn_completion(
            SpawnCompletionPolicy::PreserveAcknowledgedCancellationResult,
            false,
            true,
            true,
            None,
            7_u8,
        ),
        Err(JoinError::Cancelled(_))
    ));
    assert!(matches!(
        classify_spawn_completion(
            SpawnCompletionPolicy::CancellationDominant,
            false,
            true,
            true,
            Some(reason),
            7_u8,
        ),
        Err(JoinError::Cancelled(_))
    ));
    match classify_spawn_completion(
        SpawnCompletionPolicy::CancellationDominant,
        true,
        true,
        true,
        None,
        7_u8,
    ) {
        Err(JoinError::Cancelled(reason)) => {
            assert_eq!(reason.message.as_deref(), Some("join channel closed"));
        }
        other => panic!("reasonless cancellation must retain its v0.4.3 fallback: {other:?}"),
    }
}

#[test]
fn spawn_completion_preserves_reasonless_cancellation_compatibility() {
    let cx = Cx::for_testing();
    cx.inner.write().fast_cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let observed = block_on(observe_spawn_completion(
        async { 7_u8 },
        cx,
        SpawnCompletionPolicy::PreserveAcknowledgedCancellationResult,
    ));

    match observed.classify() {
        Err(JoinError::Cancelled(reason)) => {
            assert_eq!(reason.message.as_deref(), Some("join channel closed"));
        }
        other => panic!(
            "v0.4.3 classified reasonless cancellation as an outer join cancellation: {other:?}"
        ),
    }
}

#[test]
fn completion_state_is_frozen_after_terminal_observation() {
    for policy in [
        SpawnCompletionPolicy::PreserveAcknowledgedCancellationResult,
        SpawnCompletionPolicy::CancellationDominant,
    ] {
        let cx = Cx::for_testing();
        let observed = block_on(observe_spawn_completion(async { 7_u8 }, cx.clone(), policy));

        cx.cancel_with(
            crate::types::CancelKind::User,
            Some("late abort after Poll::Ready"),
        );

        assert_eq!(
            observed.classify(),
            Ok(7),
            "cancellation requested after terminal observation must not overwrite an already-classified value under {policy:?}",
        );
    }
}

#[test]
fn soft_blocking_completion_releases_pending_wait_on_cancellation() {
    struct PendingWait(Arc<std::sync::atomic::AtomicUsize>);
    impl Future for PendingWait {
        type Output = u8;

        fn poll(self: std::pin::Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> {
            Poll::Pending
        }
    }
    impl Drop for PendingWait {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    struct WakeCount(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    for masked in [false, true] {
        let cx = test_cx();
        let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let wake_count = Arc::new(WakeCount(std::sync::atomic::AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wake_count));
        let mut task = Context::from_waker(&waker);
        let mut operation = Box::pin(observe_spawn_completion(
            PendingWait(Arc::clone(&dropped)),
            cx.clone(),
            SpawnCompletionPolicy::CancelPendingBlocking,
        ));
        assert!(operation.as_mut().poll(&mut task).is_pending());
        let reason = CancelReason::user("blocked endpoint cancelled");
        if masked {
            cx.masked(|| {
                cx.cancel_with_reason(reason.clone());
                assert!(operation.as_mut().poll(&mut task).is_pending());
                assert_eq!(dropped.load(Ordering::SeqCst), 0);
            });
        } else {
            cx.cancel_with_reason(reason.clone());
        }
        assert!(wake_count.0.load(Ordering::SeqCst) > 0);
        let Poll::Ready(terminal) = operation.as_mut().poll(&mut task) else {
            panic!("cancellation must release the pending blocking wait");
        };
        assert_eq!(terminal.classify(), Err(JoinError::Cancelled(reason)));
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn soft_blocking_completion_skips_cancelled_dispatch_and_retains_poll_panics() {
    let cx = test_cx();
    let reason = CancelReason::user("cancel before dispatch");
    cx.cancel_with_reason(reason.clone());
    let calls = std::cell::Cell::new(0);
    let skipped = std::future::poll_fn(|_| {
        calls.set(calls.get() + 1);
        Poll::Ready(9_u8)
    });
    let terminal = block_on(observe_spawn_completion(
        skipped,
        cx,
        SpawnCompletionPolicy::CancelPendingBlocking,
    ));
    assert_eq!(terminal.classify(), Err(JoinError::Cancelled(reason)));
    assert_eq!(calls.get(), 0);

    let cx = test_cx();
    let mut polled = false;
    let panicking = std::future::poll_fn(|_| -> Poll<u8> {
        assert!(!polled, "completed blocking operation panicked");
        polled = true;
        Poll::Pending
    });
    let mut operation = Box::pin(observe_spawn_completion(
        panicking,
        cx.clone(),
        SpawnCompletionPolicy::CancelPendingBlocking,
    ));
    let mut task = Context::from_waker(Waker::noop());
    assert!(operation.as_mut().poll(&mut task).is_pending());
    cx.cancel_with_reason(CancelReason::user("cancel after pool completion"));
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            operation.as_mut().poll(&mut task)
        }))
        .is_err(),
        "a completed pool panic retains precedence over cancellation"
    );
}

#[test]
fn ordinary_and_structured_spawn_completion_still_await_pending_futures() {
    for policy in [
        SpawnCompletionPolicy::PreserveAcknowledgedCancellationResult,
        SpawnCompletionPolicy::CancellationDominant,
    ] {
        let cx = test_cx();
        let mut operation = Box::pin(observe_spawn_completion(
            std::future::pending::<u8>(),
            cx.clone(),
            policy,
        ));
        let mut task = Context::from_waker(Waker::noop());
        assert!(operation.as_mut().poll(&mut task).is_pending());
        cx.cancel_with_reason(CancelReason::user("cooperative cleanup requested"));
        assert!(operation.as_mut().poll(&mut task).is_pending());
    }
}

#[test]
fn task_handle_basic() {
    init_test("task_handle_basic");
    crate::test_section!("setup");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(1, 0));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();

    let mut handle = TaskHandle::new(task_id, rx, std::sync::Weak::new());
    crate::assert_with_log!(
        handle.task_id() == task_id,
        "task id matches",
        task_id,
        handle.task_id()
    );
    crate::assert_with_log!(
        !handle.is_finished(),
        "handle not finished",
        false,
        handle.is_finished()
    );

    // Send the result
    crate::test_section!("send");
    tx.send(&cx, Ok::<i32, JoinError>(42)).expect("send failed");

    // Join should succeed
    crate::test_section!("join");
    let result = block_on(handle.join(&cx));
    let expected: Result<i32, JoinError> = Ok(42);
    crate::assert_with_log!(result == expected, "join result", expected, result);
    crate::test_complete!("task_handle_basic");
}

#[test]
fn task_handle_cancelled() {
    init_test("task_handle_cancelled");
    crate::test_section!("setup");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(1, 0));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();

    let mut handle = TaskHandle::new(task_id, rx, std::sync::Weak::new());

    // Send a cancelled result
    crate::test_section!("send");
    tx.send(
        &cx,
        Err::<i32, JoinError>(JoinError::Cancelled(CancelReason::race_loser())),
    )
    .expect("send failed");

    crate::test_section!("join");
    let result = block_on(handle.join(&cx));
    match result {
        Err(JoinError::Cancelled(r)) => {
            crate::assert_with_log!(
                matches!(r.kind, crate::types::CancelKind::RaceLost),
                "cancel kind is race lost",
                crate::types::CancelKind::RaceLost,
                r.kind
            );
        }
        _ => unreachable!("expected Cancelled"),
    }
    crate::test_complete!("task_handle_cancelled");
}

#[test]
fn join_closed_uses_cancel_reason() {
    init_test("join_closed_uses_cancel_reason");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(1, 0));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();

    {
        let mut lock = cx.inner.write();
        lock.set_cancel_requested(true);
        lock.cancel_reason = Some(CancelReason::timeout());
    }

    drop(tx);
    let mut handle = TaskHandle::new(task_id, rx, std::sync::Arc::downgrade(&cx.inner));

    let result = block_on(handle.join(&cx));
    match result {
        Err(JoinError::Cancelled(r)) => {
            crate::assert_with_log!(
                r.kind == CancelKind::Timeout,
                "cancel kind is timeout",
                CancelKind::Timeout,
                r.kind
            );
        }
        _ => unreachable!("expected Cancelled"),
    }
    crate::test_complete!("join_closed_uses_cancel_reason");
}

#[test]
fn task_handle_panicked() {
    init_test("task_handle_panicked");
    crate::test_section!("setup");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(1, 0));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();

    let mut handle = TaskHandle::new(task_id, rx, std::sync::Weak::new());

    crate::test_section!("send");
    tx.send(
        &cx,
        Err::<i32, JoinError>(JoinError::Panicked(PanicPayload::new("boom"))),
    )
    .expect("send failed");

    crate::test_section!("join");
    let result = block_on(handle.join(&cx));
    match result {
        Err(JoinError::Panicked(p)) => {
            let payload = p.to_string();
            crate::assert_with_log!(
                payload.contains("boom"),
                "panic payload contains boom",
                true,
                payload
            );
        }
        _ => unreachable!("expected Panicked"),
    }
    crate::test_complete!("task_handle_panicked");
}

#[test]
fn join_error_display() {
    init_test("join_error_display");
    let cancelled = JoinError::Cancelled(CancelReason::user("stop"));
    let cancelled_text = cancelled.to_string();
    crate::assert_with_log!(
        cancelled_text.contains("task was cancelled"),
        "cancelled display mentions cancelled",
        true,
        cancelled_text
    );
    crate::assert_with_log!(
        cancelled_text.contains("stop"),
        "cancelled display includes reason",
        true,
        cancelled_text
    );

    let panicked = JoinError::Panicked(PanicPayload::new("crash"));
    let panicked_text = panicked.to_string();
    crate::assert_with_log!(
        panicked_text.contains("task panicked"),
        "panicked display mentions panic",
        true,
        panicked_text
    );
    crate::assert_with_log!(
        panicked_text.contains("crash"),
        "panicked display includes payload",
        true,
        panicked_text
    );

    let terminal = JoinError::PolledAfterCompletion;
    let terminal_text = terminal.to_string();
    crate::assert_with_log!(
        terminal_text.contains("polled after completion"),
        "terminal repoll display mentions completion",
        true,
        terminal_text
    );
    crate::test_complete!("join_error_display");
}

#[test]
fn drop_join_does_not_abort_if_result_already_ready() {
    init_test("drop_join_does_not_abort_if_result_already_ready");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(9, 0));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    tx.send(&cx, Ok::<i32, JoinError>(7))
        .expect("send should succeed");

    let mut handle = TaskHandle::new(task_id, rx, std::sync::Arc::downgrade(&cx.inner));
    drop(handle.join(&cx));

    let (cancel_requested, cancel_reason_is_none) = {
        let guard = cx.inner.read();
        (guard.cancel_requested, guard.cancel_reason.is_none())
    };
    crate::assert_with_log!(
        !cancel_requested,
        "dropping a ready join must not request cancellation",
        false,
        cancel_requested
    );
    crate::assert_with_log!(
        cancel_reason_is_none,
        "dropping a ready join must not overwrite cancel reason",
        true,
        cancel_reason_is_none
    );
    crate::test_complete!("drop_join_does_not_abort_if_result_already_ready");
}

#[test]
fn drop_join_does_not_abort_if_channel_already_closed() {
    init_test("drop_join_does_not_abort_if_channel_already_closed");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(10, 0));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    drop(tx);

    let mut handle = TaskHandle::new(task_id, rx, std::sync::Arc::downgrade(&cx.inner));
    drop(handle.join(&cx));

    let (cancel_requested, cancel_reason_is_none) = {
        let guard = cx.inner.read();
        (guard.cancel_requested, guard.cancel_reason.is_none())
    };
    crate::assert_with_log!(
        !cancel_requested,
        "dropping a closed join must not request cancellation",
        false,
        cancel_requested
    );
    crate::assert_with_log!(
        cancel_reason_is_none,
        "dropping a closed join must not overwrite cancel reason",
        true,
        cancel_reason_is_none
    );
    crate::test_complete!("drop_join_does_not_abort_if_channel_already_closed");
}

#[test]
fn drop_task_handle_detaches_without_requesting_cancel() {
    init_test("drop_task_handle_detaches_without_requesting_cancel");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(10, 1));
    let (_tx, rx) = oneshot::channel::<Result<i32, JoinError>>();

    let handle = TaskHandle::new(task_id, rx, std::sync::Arc::downgrade(&cx.inner));
    drop(handle);

    let (cancel_requested, cancel_reason_is_none) = {
        let guard = cx.inner.read();
        (guard.cancel_requested, guard.cancel_reason.is_none())
    };
    crate::assert_with_log!(
        !cancel_requested,
        "dropping TaskHandle itself must detach rather than request cancellation",
        false,
        cancel_requested
    );
    crate::assert_with_log!(
        cancel_reason_is_none,
        "detaching by dropping TaskHandle must not stamp a cancel reason",
        true,
        cancel_reason_is_none
    );
    crate::test_complete!("drop_task_handle_detaches_without_requesting_cancel");
}

#[test]
fn abort_then_join_closed_channel_preserves_abort_reason() {
    init_test("abort_then_join_closed_channel_preserves_abort_reason");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(10, 2));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();

    let mut handle = TaskHandle::new(task_id, rx, std::sync::Arc::downgrade(&cx.inner));
    handle.abort_with_reason(CancelReason::timeout());
    crate::assert_with_log!(
        cx.is_cancel_requested(),
        "TaskHandle abort publishes through its live Cx envelope",
        true,
        cx.is_cancel_requested()
    );
    drop(tx);

    let result = block_on(handle.join(&cx));
    crate::assert_with_log!(
        matches!(
            result,
            Err(JoinError::Cancelled(CancelReason {
                kind: CancelKind::Timeout,
                ..
            }))
        ),
        "join after explicit abort preserves the stronger timeout reason",
        "Err(JoinError::Cancelled(Timeout))",
        format!("{result:?}")
    );
    crate::test_complete!("abort_then_join_closed_channel_preserves_abort_reason");
}

#[test]
fn late_abort_cannot_reopen_completed_cancel_waker_registry() {
    init_test("late_abort_cannot_reopen_completed_cancel_waker_registry");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(10, 20));
    let (_tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let handle = TaskHandle::new(task_id, rx, Arc::downgrade(&cx.inner));

    let retired = cx.inner.write().take_cancel_wakers();
    drop(retired);
    handle.abort_with_reason(CancelReason::shutdown());

    let inner = cx.inner.read();
    assert!(inner.cancel_requested);
    assert!(
        inner
            .cancel_reason
            .as_ref()
            .is_some_and(|reason| reason.is_kind(CancelKind::Shutdown))
    );
    assert!(inner.cancel_waker_registry_closed);
    assert!(
        !inner.cancel_wakers_pending,
        "a terminal context cannot acquire new Waker publication debt"
    );
    crate::test_complete!("late_abort_cannot_reopen_completed_cancel_waker_registry");
}

#[test]
fn abort_reason_survives_task_context_teardown() {
    init_test("abort_reason_survives_task_context_teardown");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(10, 3));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let mut handle = TaskHandle::new(task_id, rx, std::sync::Weak::new());

    handle.abort_with_reason(CancelReason::race_loser());
    drop(tx);

    let result = block_on(handle.join(&cx));
    crate::assert_with_log!(
        matches!(
            result,
            Err(JoinError::Cancelled(CancelReason {
                kind: CancelKind::RaceLost,
                ..
            }))
        ),
        "closed join retains explicit reason after task context teardown",
        "Err(JoinError::Cancelled(RaceLost))",
        format!("{result:?}")
    );
    crate::test_complete!("abort_reason_survives_task_context_teardown");
}

#[test]
fn pending_try_join_uses_admitted_context_cancel_reason() {
    init_test("pending_try_join_uses_admitted_context_cancel_reason");
    let cx = test_cx();
    let provisional = TaskId::from_arena(ArenaIndex::new(10, 4));
    let canonical = TaskId::from_arena(ArenaIndex::new(10, 5));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let admitted = Arc::new(crate::runtime::spawn_mailbox::AdmittedTaskSlot::new());
    let mut handle = TaskHandle::new_pending(provisional, rx, Arc::clone(&admitted));

    admitted
        .set(crate::runtime::spawn_mailbox::AdmittedTask::published(
            canonical,
            Arc::downgrade(&cx.inner),
        ))
        .expect("admitted identity publishes");
    cx.set_cancel_reason(CancelReason::shutdown());
    drop(tx);

    let result = handle.try_join();
    crate::assert_with_log!(
        matches!(
            result,
            Err(JoinError::Cancelled(CancelReason {
                kind: CancelKind::Shutdown,
                ..
            }))
        ),
        "try_join resolves the admitted mailbox context dynamically",
        "Err(JoinError::Cancelled(Shutdown))",
        format!("{result:?}")
    );
    crate::test_complete!("pending_try_join_uses_admitted_context_cancel_reason");
}

#[test]
fn pending_join_resolves_admission_after_future_construction() {
    init_test("pending_join_resolves_admission_after_future_construction");
    let cx = test_cx();
    let provisional = TaskId::from_arena(ArenaIndex::new(10, 6));
    let canonical = TaskId::from_arena(ArenaIndex::new(10, 7));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let admitted = Arc::new(crate::runtime::spawn_mailbox::AdmittedTaskSlot::new());
    let mut handle = TaskHandle::new_pending(provisional, rx, Arc::clone(&admitted));

    let join = handle.join(&cx);
    admitted
        .set(crate::runtime::spawn_mailbox::AdmittedTask::published(
            canonical,
            Arc::downgrade(&cx.inner),
        ))
        .expect("late admitted identity publishes");
    cx.set_cancel_reason(CancelReason::timeout());
    drop(tx);

    let result = block_on(join);
    crate::assert_with_log!(
        matches!(
            result,
            Err(JoinError::Cancelled(CancelReason {
                kind: CancelKind::Timeout,
                ..
            }))
        ),
        "join future resolves admission published after construction",
        "Err(JoinError::Cancelled(Timeout))",
        format!("{result:?}")
    );
    crate::test_complete!("pending_join_resolves_admission_after_future_construction");
}

#[test]
fn pending_requested_reason_strengthens_queued_denial() {
    init_test("pending_requested_reason_strengthens_queued_denial");
    let cx = test_cx();
    let provisional = TaskId::from_arena(ArenaIndex::new(10, 8));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let admitted = Arc::new(crate::runtime::spawn_mailbox::AdmittedTaskSlot::new());
    let mut handle = TaskHandle::new_pending(provisional, rx, admitted);

    tx.send(
        &cx,
        Err(JoinError::Cancelled(CancelReason::user(
            "spawn admission failed",
        ))),
    )
    .expect("denial result queues");
    handle.abort_with_reason(CancelReason::race_loser());

    let result = block_on(handle.join(&cx));
    crate::assert_with_log!(
        matches!(
            result,
            Err(JoinError::Cancelled(CancelReason {
                kind: CancelKind::RaceLost,
                ..
            }))
        ),
        "queued weaker denial is strengthened by pending RaceLost request",
        "Err(JoinError::Cancelled(RaceLost))",
        format!("{result:?}")
    );

    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let admitted = Arc::new(crate::runtime::spawn_mailbox::AdmittedTaskSlot::new());
    let mut handle = TaskHandle::new_pending(provisional, rx, admitted);
    tx.send(
        &cx,
        Err(JoinError::Cancelled(CancelReason::user(
            "spawn admission failed",
        ))),
    )
    .expect("second denial result queues");
    handle.abort_with_reason(CancelReason::race_loser());
    let try_result = handle.try_join();
    crate::assert_with_log!(
        matches!(
            try_result,
            Err(JoinError::Cancelled(CancelReason {
                kind: CancelKind::RaceLost,
                ..
            }))
        ),
        "try_join also strengthens a queued weaker denial",
        "Err(JoinError::Cancelled(RaceLost))",
        format!("{try_result:?}")
    );
    crate::test_complete!("pending_requested_reason_strengthens_queued_denial");
}

#[test]
fn concurrent_pending_abort_requests_keep_strongest_reason() {
    init_test("concurrent_pending_abort_requests_keep_strongest_reason");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(10, 9));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let handle = Arc::new(TaskHandle::new(task_id, rx, Weak::new()));
    let barrier = Arc::new(std::sync::Barrier::new(3));

    let race_handle = Arc::clone(&handle);
    let race_barrier = Arc::clone(&barrier);
    let race = std::thread::spawn(move || {
        race_barrier.wait();
        for _ in 0..128 {
            race_handle.abort_with_reason(CancelReason::race_loser());
        }
    });
    let shutdown_handle = Arc::clone(&handle);
    let shutdown_barrier = Arc::clone(&barrier);
    let shutdown = std::thread::spawn(move || {
        shutdown_barrier.wait();
        for _ in 0..128 {
            shutdown_handle.abort_with_reason(CancelReason::shutdown());
        }
    });
    barrier.wait();
    race.join().expect("RaceLost abort thread completes");
    shutdown.join().expect("Shutdown abort thread completes");

    let mut handle = Arc::try_unwrap(handle).expect("abort threads release handle");
    drop(tx);
    let result = block_on(handle.join(&cx));
    crate::assert_with_log!(
        matches!(
            result,
            Err(JoinError::Cancelled(CancelReason {
                kind: CancelKind::Shutdown,
                ..
            }))
        ),
        "concurrent abort requests retain the strongest reason",
        "Err(JoinError::Cancelled(Shutdown))",
        format!("{result:?}")
    );
    crate::test_complete!("concurrent_pending_abort_requests_keep_strongest_reason");
}

#[test]
fn join_future_repoll_after_success_fails_closed() {
    init_test("join_future_repoll_after_success_fails_closed");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(11, 0));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    tx.send(&cx, Ok::<i32, JoinError>(7))
        .expect("send should succeed");

    let mut handle = TaskHandle::new(task_id, rx, std::sync::Weak::new());
    let mut join = Box::pin(handle.join(&cx));
    let waker = Waker::noop();
    let mut poll_cx = Context::from_waker(waker);

    let first = join.as_mut().poll(&mut poll_cx);
    crate::assert_with_log!(
        matches!(first, Poll::Ready(Ok(7))),
        "first poll yields successful join result",
        "Poll::Ready(Ok(7))",
        format!("{first:?}")
    );

    let second = join.as_mut().poll(&mut poll_cx);
    crate::assert_with_log!(
        matches!(second, Poll::Ready(Err(JoinError::PolledAfterCompletion))),
        "terminal join repoll fails closed",
        "Poll::Ready(Err(JoinError::PolledAfterCompletion))",
        format!("{second:?}")
    );
    crate::test_complete!("join_future_repoll_after_success_fails_closed");
}

#[test]
fn join_future_repoll_after_cancelled_result_fails_closed() {
    init_test("join_future_repoll_after_cancelled_result_fails_closed");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(12, 0));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    tx.send(
        &cx,
        Err::<i32, JoinError>(JoinError::Cancelled(CancelReason::race_loser())),
    )
    .expect("send should succeed");

    let mut handle = TaskHandle::new(task_id, rx, std::sync::Weak::new());
    let mut join = Box::pin(handle.join(&cx));
    let waker = Waker::noop();
    let mut poll_cx = Context::from_waker(waker);

    let first = join.as_mut().poll(&mut poll_cx);
    crate::assert_with_log!(
        matches!(
            first,
            Poll::Ready(Err(JoinError::Cancelled(CancelReason {
                kind: CancelKind::RaceLost,
                ..
            })))
        ),
        "first poll preserves task cancellation result",
        "Poll::Ready(Err(JoinError::Cancelled(RaceLost)))",
        format!("{first:?}")
    );

    let second = join.as_mut().poll(&mut poll_cx);
    crate::assert_with_log!(
        matches!(second, Poll::Ready(Err(JoinError::PolledAfterCompletion))),
        "cancelled join repoll fails closed",
        "Poll::Ready(Err(JoinError::PolledAfterCompletion))",
        format!("{second:?}")
    );
    crate::test_complete!("join_future_repoll_after_cancelled_result_fails_closed");
}

#[test]
fn join_future_repoll_after_closed_channel_fails_closed() {
    init_test("join_future_repoll_after_closed_channel_fails_closed");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(13, 0));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    drop(tx);

    let mut handle = TaskHandle::new(task_id, rx, std::sync::Arc::downgrade(&cx.inner));
    let mut join = Box::pin(handle.join(&cx));
    let waker = Waker::noop();
    let mut poll_cx = Context::from_waker(waker);

    let first = join.as_mut().poll(&mut poll_cx);
    crate::assert_with_log!(
        matches!(first, Poll::Ready(Err(JoinError::Cancelled(_)))),
        "closed join still maps to cancelled on first poll",
        "Poll::Ready(Err(JoinError::Cancelled(_)))",
        format!("{first:?}")
    );

    let second = join.as_mut().poll(&mut poll_cx);
    crate::assert_with_log!(
        matches!(second, Poll::Ready(Err(JoinError::PolledAfterCompletion))),
        "closed join repoll fails closed",
        "Poll::Ready(Err(JoinError::PolledAfterCompletion))",
        format!("{second:?}")
    );
    crate::test_complete!("join_future_repoll_after_closed_channel_fails_closed");
}

#[test]
fn defuse_drop_abort_skips_pending_join_abort() {
    init_test("defuse_drop_abort_skips_pending_join_abort");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(14, 0));
    let (_tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let mut handle = TaskHandle::new(task_id, rx, std::sync::Arc::downgrade(&cx.inner));

    let mut join = handle.join(&cx);
    join.defuse_drop_abort();
    drop(join);

    let (cancel_requested, cancel_reason_is_none) = {
        let guard = cx.inner.read();
        (guard.cancel_requested, guard.cancel_reason.is_none())
    };
    crate::assert_with_log!(
        !cancel_requested,
        "defused pending join drop must not request cancellation",
        false,
        cancel_requested
    );
    crate::assert_with_log!(
        cancel_reason_is_none,
        "defused pending join drop must not stamp cancel reason",
        true,
        cancel_reason_is_none
    );
    crate::test_complete!("defuse_drop_abort_skips_pending_join_abort");
}

#[test]
fn drop_join_with_weaker_reason_preserves_stronger_existing_cancel_reason() {
    init_test("drop_join_with_weaker_reason_preserves_stronger_existing_cancel_reason");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(14, 1));
    let (_tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let mut handle = TaskHandle::new(task_id, rx, std::sync::Arc::downgrade(&cx.inner));

    handle.abort_with_reason(CancelReason::timeout());
    drop(handle.join_with_drop_reason(&cx, CancelReason::user("race cleanup")));

    let guard = cx.inner.read();
    let reason = guard
        .cancel_reason
        .clone()
        .expect("drop join should leave existing cancel reason intact");
    crate::assert_with_log!(
        guard.cancel_requested,
        "drop join still marks cancellation requested",
        true,
        guard.cancel_requested
    );
    crate::assert_with_log!(
        reason.kind == CancelKind::Timeout,
        "weaker drop reason must not downgrade existing timeout cancel reason",
        CancelKind::Timeout,
        reason.kind
    );

    crate::test_complete!("drop_join_with_weaker_reason_preserves_stronger_existing_cancel_reason");
}

#[test]
fn drop_join_with_stronger_reason_strengthens_existing_cancel_reason() {
    init_test("drop_join_with_stronger_reason_strengthens_existing_cancel_reason");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(14, 2));
    let (_tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let mut handle = TaskHandle::new(task_id, rx, std::sync::Arc::downgrade(&cx.inner));

    handle.abort_with_reason(CancelReason::user("soft stop"));
    drop(handle.join_with_drop_reason(&cx, CancelReason::timeout()));

    let guard = cx.inner.read();
    let reason = guard
        .cancel_reason
        .clone()
        .expect("drop join should strengthen existing cancel reason");
    crate::assert_with_log!(
        guard.cancel_requested,
        "drop join marks cancellation requested",
        true,
        guard.cancel_requested
    );
    crate::assert_with_log!(
        reason.kind == CancelKind::Timeout,
        "stronger drop reason must upgrade existing cancel reason",
        CancelKind::Timeout,
        reason.kind
    );

    crate::test_complete!("drop_join_with_stronger_reason_strengthens_existing_cancel_reason");
}

// =========================================================================
// Wave 27: Data-type trait coverage
// =========================================================================

#[test]
fn join_error_debug_cancelled() {
    let err = JoinError::Cancelled(CancelReason::user("test"));
    let dbg = format!("{err:?}");
    assert!(dbg.contains("Cancelled"));
}

#[test]
fn join_error_debug_panicked() {
    let err = JoinError::Panicked(PanicPayload::new("oops"));
    let dbg = format!("{err:?}");
    assert!(dbg.contains("Panicked"));
}

#[test]
fn join_error_debug_polled_after_completion() {
    let err = JoinError::PolledAfterCompletion;
    let dbg = format!("{err:?}");
    assert!(dbg.contains("PolledAfterCompletion"));
}

#[test]
fn join_error_clone() {
    let err = JoinError::Cancelled(CancelReason::timeout());
    let err2 = err.clone();
    assert_eq!(err, err2);
}

#[test]
fn join_error_eq() {
    let a = JoinError::Cancelled(CancelReason::user("a"));
    let b = JoinError::Cancelled(CancelReason::user("a"));
    assert_eq!(a, b);

    let c = JoinError::Panicked(PanicPayload::new("x"));
    assert_ne!(a, c);
}

#[test]
fn join_error_is_std_error() {
    let err: &dyn std::error::Error = &JoinError::Cancelled(CancelReason::user("e"));
    // std::error::Error requires Display + Debug
    let _ = format!("{err}");
    let _ = format!("{err:?}");
}

#[test]
fn task_handle_debug() {
    let task_id = TaskId::from_arena(ArenaIndex::new(5, 0));
    let (_tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let handle = TaskHandle::new(task_id, rx, std::sync::Weak::new());
    let dbg = format!("{handle:?}");
    assert!(dbg.contains("TaskHandle"));
}

#[test]
fn try_join_not_ready() {
    let task_id = TaskId::from_arena(ArenaIndex::new(20, 0));
    let (_tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let mut handle = TaskHandle::new(task_id, rx, std::sync::Weak::new());
    let result = handle.try_join();
    assert!(matches!(result, Ok(None)));
}

#[test]
fn try_join_ready() {
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(21, 0));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    tx.send(&cx, Ok(99)).expect("send");
    let mut handle = TaskHandle::new(task_id, rx, std::sync::Weak::new());
    let first = handle.try_join();
    assert_eq!(first.unwrap(), Some(99));
    assert!(handle.terminal_consumed_for_test());

    let second = handle.try_join();
    assert!(matches!(second, Err(JoinError::PolledAfterCompletion)));
}

#[test]
fn try_join_closed_channel() {
    let task_id = TaskId::from_arena(ArenaIndex::new(22, 0));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    drop(tx);
    let mut handle = TaskHandle::new(task_id, rx, std::sync::Weak::new());
    let first = handle.try_join();
    assert!(matches!(first, Err(JoinError::Cancelled(_))));
    assert!(handle.terminal_consumed_for_test());

    let second = handle.try_join();
    assert!(matches!(second, Err(JoinError::PolledAfterCompletion)));
}

#[test]
fn try_join_after_join_completion_fails_closed() {
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(23, 0));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    tx.send(&cx, Ok(123)).expect("send");
    let mut handle = TaskHandle::new(task_id, rx, std::sync::Weak::new());

    let result = block_on(handle.join(&cx));
    assert_eq!(result.unwrap(), 123);
    assert!(handle.terminal_consumed_for_test());

    let second = handle.try_join();
    assert!(matches!(second, Err(JoinError::PolledAfterCompletion)));
}

// =========================================================================
// poll_join: wake registration must survive a Pending poll
// (br-asupersync-tncxj9)
// =========================================================================

fn counting_waker(counter: Arc<std::sync::atomic::AtomicUsize>) -> Waker {
    struct CountingWaker {
        counter: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl std::task::Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.counter
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.counter
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    Waker::from(Arc::new(CountingWaker { counter }))
}

#[test]
fn poll_join_pending_registration_survives_repolls_and_completion_wakes() {
    init_test("poll_join_pending_registration_survives_repolls_and_completion_wakes");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(15, 0));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let mut handle = TaskHandle::new(task_id, rx, std::sync::Weak::new());

    let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let waker = counting_waker(Arc::clone(&wakes));
    let mut poll_cx = Context::from_waker(&waker);

    // Poll twice. The second Pending must not have discarded the
    // registration installed by the first: a per-poll join future would
    // retire its waiter on drop and leave the caller with no wake source.
    for poll in 0..2 {
        let pending = handle.poll_join(&mut poll_cx);
        crate::assert_with_log!(
            pending.is_pending(),
            "unfinished task polls pending",
            "Poll::Pending",
            format!("poll {poll}: {pending:?}")
        );
    }
    crate::assert_with_log!(
        wakes.load(std::sync::atomic::Ordering::Relaxed) == 0,
        "a still-running task owes no wake",
        0,
        wakes.load(std::sync::atomic::Ordering::Relaxed)
    );

    tx.send(&cx, Ok::<i32, JoinError>(11))
        .expect("result sends");
    crate::assert_with_log!(
        wakes.load(std::sync::atomic::Ordering::Relaxed) == 1,
        "completion wakes the waker registered by the last poll_join",
        1,
        wakes.load(std::sync::atomic::Ordering::Relaxed)
    );

    let ready = handle.poll_join(&mut poll_cx);
    crate::assert_with_log!(
        matches!(ready, Poll::Ready(Ok(11))),
        "poll_join yields the task result",
        "Poll::Ready(Ok(11))",
        format!("{ready:?}")
    );

    let repoll = handle.poll_join(&mut poll_cx);
    crate::assert_with_log!(
        matches!(repoll, Poll::Ready(Err(JoinError::PolledAfterCompletion))),
        "terminal poll_join repoll fails closed",
        "Poll::Ready(Err(JoinError::PolledAfterCompletion))",
        format!("{repoll:?}")
    );
    crate::test_complete!("poll_join_pending_registration_survives_repolls_and_completion_wakes");
}

#[test]
fn poll_join_pending_does_not_request_cancellation() {
    init_test("poll_join_pending_does_not_request_cancellation");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(15, 1));
    let (_tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let mut handle = TaskHandle::new(task_id, rx, std::sync::Arc::downgrade(&cx.inner));

    let waker = Waker::noop();
    let mut poll_cx = Context::from_waker(waker);
    assert!(handle.poll_join(&mut poll_cx).is_pending());
    // Walking away from a poll-based join is not a cancellation request:
    // unlike JoinFuture there is no drop that could carry that meaning.
    drop(handle);

    let (cancel_requested, cancel_reason_is_none) = {
        let guard = cx.inner.read();
        (guard.cancel_requested, guard.cancel_reason.is_none())
    };
    crate::assert_with_log!(
        !cancel_requested,
        "abandoning poll_join must not request cancellation",
        false,
        cancel_requested
    );
    crate::assert_with_log!(
        cancel_reason_is_none,
        "abandoning poll_join must not stamp a cancel reason",
        true,
        cancel_reason_is_none
    );
    crate::test_complete!("poll_join_pending_does_not_request_cancellation");
}

#[test]
fn restricted_observer_can_join_and_cancel_without_consuming_later_result() {
    let observer = Cx::<cap::None>::detached_cancel_context();
    let child = test_cx();
    let (tx, rx) = task_result_channel::<i32>();
    let mut handle = TaskHandle::new(
        TaskId::from_arena(ArenaIndex::new(35, 20)),
        rx,
        Arc::downgrade(&child.inner),
    );
    let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let waker = counting_waker(Arc::clone(&wakes));
    let mut poll_cx = Context::from_waker(&waker);
    let mut joining = Box::pin(handle.join_cancellable(&observer));
    assert!(joining.as_mut().poll(&mut poll_cx).is_pending());
    let reason = CancelReason::user("restricted observer cancelled");
    observer.set_cancel_reason(reason.clone());
    assert!(wakes.load(Ordering::Acquire) > 0);
    assert_eq!(
        joining.as_mut().poll(&mut poll_cx),
        Poll::Ready(Err(JoinError::Cancelled(reason.clone())))
    );
    assert_eq!(child.cancel_reason(), Some(reason));
    drop(joining);
    assert!(!handle.terminal_consumed_for_test());
    publish_terminal_result(tx, Ok(73));
    assert_eq!(block_on(handle.join(&observer)), Ok(73));
}

#[test]
fn restricted_observer_retired_result_wins_over_cancellation() {
    let observer = Cx::<cap::None>::detached_cancel_context();
    observer.set_cancel_reason(CancelReason::user("already cancelled"));
    let child = test_cx();
    let (tx, rx) = task_result_channel::<i32>();
    let mut handle = TaskHandle::new(
        TaskId::from_arena(ArenaIndex::new(35, 21)),
        rx,
        Arc::downgrade(&child.inner),
    );
    publish_terminal_result(tx, Ok(41));
    assert_eq!(block_on(handle.join_cancellable(&observer)), Ok(41));
    assert!(!child.is_cancel_requested());
}

#[test]
fn cancellable_join_wakes_on_caller_cancel_and_keeps_the_terminal_for_rejoin() {
    let caller = test_cx();
    let child = test_cx();
    let reason = CancelReason::user("caller stopped waiting");
    let (tx, rx) = task_result_channel::<i32>();
    let mut handle = TaskHandle::new(
        TaskId::from_arena(ArenaIndex::new(35, 0)),
        rx,
        Arc::downgrade(&child.inner),
    );
    let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let waker = counting_waker(Arc::clone(&wakes));
    let mut poll_cx = Context::from_waker(&waker);
    let mut joining = Box::pin(handle.join_cancellable(&caller));
    for _ in 0..3 {
        assert!(joining.as_mut().poll(&mut poll_cx).is_pending());
        assert_eq!(caller.inner.read().cancel_waker_registrations.len(), 1);
    }
    assert_eq!(wakes.load(Ordering::Acquire), 0);
    caller.set_cancel_reason(reason.clone());
    assert!(
        wakes.load(Ordering::Acquire) > 0,
        "cancellation alone wakes the wait"
    );
    assert_eq!(
        joining.as_mut().poll(&mut poll_cx),
        Poll::Ready(Err(JoinError::Cancelled(reason.clone())))
    );
    assert_eq!(caller.inner.read().cancel_waker_registrations.len(), 0);
    assert_eq!(child.cancel_reason(), Some(reason));
    assert_eq!(
        joining.as_mut().poll(&mut poll_cx),
        Poll::Ready(Err(JoinError::PolledAfterCompletion))
    );
    let wakes_after_return = wakes.load(Ordering::Acquire);
    drop(joining);
    assert!(!handle.terminal_consumed_for_test());
    assert!(!handle.is_finished());
    publish_terminal_result(tx, Ok(73));
    assert_eq!(
        wakes.load(Ordering::Acquire),
        wakes_after_return,
        "the completed wait leaves no result waiter behind"
    );
    assert_eq!(block_on(handle.join(&caller)), Ok(73));
    assert_eq!(handle.try_join(), Err(JoinError::PolledAfterCompletion));
}

#[test]
fn cancellable_join_retired_results_outrank_precancelled_caller() {
    for terminal in [
        Ok(7),
        Err(JoinError::Panicked(PanicPayload::new("completed panic"))),
        Err(JoinError::Cancelled(CancelReason::timeout())),
    ] {
        let caller = test_cx();
        let child = test_cx();
        caller.set_cancel_reason(CancelReason::shutdown());
        let (tx, rx) = task_result_channel::<i32>();
        let mut handle = TaskHandle::new(
            TaskId::from_arena(ArenaIndex::new(35, 1)),
            rx,
            Arc::downgrade(&child.inner),
        );
        publish_terminal_result(tx, terminal.clone());
        assert_eq!(block_on(handle.join_cancellable(&caller)), terminal);
        assert!(!child.is_cancel_requested());
        assert_eq!(caller.inner.read().cancel_waker_registrations.len(), 0);
        assert_eq!(handle.try_join(), Err(JoinError::PolledAfterCompletion));
    }
}

#[test]
fn cancellable_join_checkpoints_compatibility_fast_cancel_publication() {
    let caller = test_cx();
    let child = test_cx();
    caller.inner.write().fast_cancel = Arc::new(AtomicBool::new(true));
    assert!(
        !caller.is_cancel_requested(),
        "the legacy locked query is still false"
    );
    assert!(caller.cancel_reason().is_none());
    let (tx, rx) = task_result_channel::<i32>();
    let mut handle = TaskHandle::new(
        TaskId::from_arena(ArenaIndex::new(35, 8)),
        rx,
        Arc::downgrade(&child.inner),
    );
    let reason = CancelReason::user("join caller cancelled");
    let mut joining = Box::pin(handle.join_cancellable(&caller));
    assert_eq!(
        joining
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(JoinError::Cancelled(reason.clone())))
    );
    assert!(caller.is_cancel_requested());
    assert!(caller.inner.read().cancel_acknowledged);
    assert_eq!(caller.inner.read().cancel_waker_registrations.len(), 0);
    assert_eq!(child.cancel_reason(), Some(reason));
    drop(joining);
    assert!(!handle.terminal_consumed_for_test());
    publish_terminal_result(tx, Ok(23));
    assert_eq!(block_on(handle.join(&caller)), Ok(23));
}

#[test]
fn cancellable_join_checkpoints_unpublished_budget_exhaustion_with_attribution() {
    for (budget, kind) in [
        (
            Budget::INFINITE.with_deadline(Time::ZERO),
            CancelKind::Deadline,
        ),
        (Budget::INFINITE.with_poll_quota(0), CancelKind::PollQuota),
        (Budget::INFINITE.with_cost_quota(0), CancelKind::CostBudget),
    ] {
        let caller = Cx::for_testing_with_budget(budget);
        let child = test_cx();
        assert!(!caller.is_cancel_requested());
        assert!(caller.cancel_reason().is_none());
        let (tx, rx) = task_result_channel::<i32>();
        let mut handle = TaskHandle::new(
            TaskId::from_arena(ArenaIndex::new(35, 9)),
            rx,
            Arc::downgrade(&child.inner),
        );
        let mut joining = Box::pin(handle.join_cancellable(&caller));
        let Poll::Ready(Err(JoinError::Cancelled(reason))) = joining
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("the pending join must acknowledge budget exhaustion on its first poll");
        };
        assert_eq!(reason.kind, kind);
        assert_eq!(reason.origin_region, caller.region_id());
        assert_eq!(reason.origin_task, Some(caller.task_id()));
        assert_eq!(caller.cancel_reason(), Some(reason.clone()));
        assert_eq!(child.cancel_reason(), Some(reason));
        assert!(caller.inner.read().cancel_acknowledged);
        assert_eq!(caller.inner.read().cancel_waker_registrations.len(), 0);
        drop(joining);
        assert!(!handle.terminal_consumed_for_test());
        publish_terminal_result(tx, Ok(29));
        assert_eq!(block_on(handle.join(&caller)), Ok(29));
    }
}

#[test]
fn cancellable_join_does_not_consume_or_abort_a_published_unretired_result() {
    let caller = test_cx();
    let child = test_cx();
    let (tx, rx) = task_result_channel::<i32>();
    let barrier = RetirementBarrier::pending();
    let mut handle = handle_with_barrier(
        TaskId::from_arena(ArenaIndex::new(35, 2)),
        rx,
        Arc::downgrade(&child.inner),
        Arc::clone(&barrier),
    );
    publish_terminal_result(tx, Ok(41));
    let reason = CancelReason::user("published before caller cancelled");
    caller.set_cancel_reason(reason.clone());
    assert_eq!(
        block_on(handle.join_cancellable(&caller)),
        Err(JoinError::Cancelled(reason))
    );
    assert!(!child.is_cancel_requested());
    assert!(!barrier.has_waker());
    assert!(!handle.terminal_consumed_for_test());
    assert_eq!(handle.try_join(), Ok(None), "the barrier is still closed");
    barrier.open_and_wake();
    assert_eq!(block_on(handle.join_cancellable(&caller)), Ok(41));
}

#[test]
fn cancellable_join_drop_cleans_only_its_own_waiters_and_requests_cancel() {
    let caller = test_cx();
    let child = test_cx();
    let (_tx, rx) = task_result_channel::<i32>();
    let barrier = RetirementBarrier::pending();
    let mut handle = handle_with_barrier(
        TaskId::from_arena(ArenaIndex::new(35, 3)),
        rx,
        Arc::downgrade(&child.inner),
        Arc::clone(&barrier),
    );
    let mut other_observer = Box::pin(caller.cancelled());
    let mut poll_cx = Context::from_waker(Waker::noop());
    assert!(other_observer.as_mut().poll(&mut poll_cx).is_pending());
    let mut joining = Box::pin(handle.join_cancellable(&caller));
    assert!(joining.as_mut().poll(&mut poll_cx).is_pending());
    assert_eq!(caller.inner.read().cancel_waker_registrations.len(), 2);
    assert!(barrier.has_waker());
    drop(joining);
    assert_eq!(caller.inner.read().cancel_waker_registrations.len(), 1);
    assert!(!barrier.has_waker());
    assert_eq!(child.cancel_reason(), Some(CancelReason::user("abort")));
    assert!(!handle.terminal_consumed_for_test());
    caller.cancel_fast(CancelKind::User);
    assert!(other_observer.as_mut().poll(&mut poll_cx).is_ready());
    assert_eq!(caller.inner.read().cancel_waker_registrations.len(), 0);
}

#[test]
fn cancellable_join_unpolled_drop_keeps_the_existing_abort_contract() {
    let caller = test_cx();
    let child = test_cx();
    let (_tx, rx) = task_result_channel::<i32>();
    let mut handle = TaskHandle::new(
        TaskId::from_arena(ArenaIndex::new(35, 4)),
        rx,
        Arc::downgrade(&child.inner),
    );
    drop(handle.join_cancellable(&caller));
    assert_eq!(child.cancel_reason(), Some(CancelReason::user("abort")));
    assert_eq!(caller.inner.read().cancel_waker_registrations.len(), 0);
    assert!(!handle.terminal_consumed_for_test());
}

#[test]
fn cancellable_join_respects_masks_and_unmask_wakes_the_pending_wait() {
    let caller = test_cx();
    let child = test_cx();
    let reason = CancelReason::user("masked caller");
    let (_tx, rx) = task_result_channel::<i32>();
    let mut handle = TaskHandle::new(
        TaskId::from_arena(ArenaIndex::new(35, 5)),
        rx,
        Arc::downgrade(&child.inner),
    );
    let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let waker = counting_waker(Arc::clone(&wakes));
    let mut poll_cx = Context::from_waker(&waker);
    let mut joining = Box::pin(handle.join_cancellable(&caller));
    caller.set_cancel_reason(reason.clone());
    caller.masked(|| {
        assert!(joining.as_mut().poll(&mut poll_cx).is_pending());
        assert!(!child.is_cancel_requested());
        wakes.store(0, Ordering::Release);
    });
    assert!(
        wakes.load(Ordering::Acquire) > 0,
        "unmask must wake the owned registration"
    );
    assert_eq!(
        joining.as_mut().poll(&mut poll_cx),
        Poll::Ready(Err(JoinError::Cancelled(reason)))
    );
    assert_eq!(caller.inner.read().cancel_waker_registrations.len(), 0);
}

#[test]
fn cancellable_join_refreshes_its_caller_waker_without_duplicate_slots() {
    let caller = test_cx();
    let child = test_cx();
    let (_tx, rx) = task_result_channel::<i32>();
    let mut handle = TaskHandle::new(
        TaskId::from_arena(ArenaIndex::new(35, 6)),
        rx,
        Arc::downgrade(&child.inner),
    );
    let first = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let second = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let first_waker = counting_waker(Arc::clone(&first));
    let second_waker = counting_waker(Arc::clone(&second));
    let mut joining = Box::pin(handle.join_cancellable(&caller));
    assert!(
        joining
            .as_mut()
            .poll(&mut Context::from_waker(&first_waker))
            .is_pending()
    );
    assert!(
        joining
            .as_mut()
            .poll(&mut Context::from_waker(&second_waker))
            .is_pending()
    );
    assert_eq!(caller.inner.read().cancel_waker_registrations.len(), 1);
    caller.cancel_fast(CancelKind::User);
    assert_eq!(first.load(Ordering::Acquire), 0);
    assert!(second.load(Ordering::Acquire) > 0);
    assert!(
        joining
            .as_mut()
            .poll(&mut Context::from_waker(&second_waker))
            .is_ready()
    );
    assert_eq!(caller.inner.read().cancel_waker_registrations.len(), 0);
}

#[test]
fn cancellable_join_rechecks_cancellation_and_terminal_after_waker_retirement() {
    struct CancelOnWakerRetirement {
        caller: Cx,
        reason: CancelReason,
        terminal: Option<TaskResultSender<i32>>,
    }
    // The destructor reenters the same caller context during refresh.
    #[allow(clippy::manual_noop_waker)]
    impl std::task::Wake for CancelOnWakerRetirement {
        fn wake(self: Arc<Self>) {}
    }
    impl Drop for CancelOnWakerRetirement {
        fn drop(&mut self) {
            if let Some(sender) = self.terminal.take() {
                publish_terminal_result(sender, Ok(17));
            }
            self.caller.set_cancel_reason(self.reason.clone());
        }
    }

    for completes_during_refresh in [false, true] {
        let caller = test_cx();
        let child = test_cx();
        let reason = CancelReason::user("reentrant caller cancellation");
        let (tx, rx) = task_result_channel::<i32>();
        let mut sender = Some(tx);
        let mut handle = TaskHandle::new(
            TaskId::from_arena(ArenaIndex::new(35, 7)),
            rx,
            Arc::downgrade(&child.inner),
        );
        let mut joining = Box::pin(handle.join_cancellable(&caller));
        {
            let waker = Waker::from(Arc::new(CancelOnWakerRetirement {
                caller: caller.clone(),
                reason: reason.clone(),
                terminal: if completes_during_refresh {
                    sender.take()
                } else {
                    None
                },
            }));
            assert!(
                joining
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
        }
        assert!(!caller.is_cancel_requested());
        let expected = if completes_during_refresh {
            Ok(17)
        } else {
            Err(JoinError::Cancelled(reason.clone()))
        };
        assert_eq!(
            joining
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(expected),
            "refresh callbacks are rechecked before parking, and a retired terminal wins"
        );
        assert_eq!(caller.inner.read().cancel_waker_registrations.len(), 0);
        drop(joining);
        if completes_during_refresh {
            assert!(!child.is_cancel_requested());
            assert!(handle.terminal_consumed_for_test());
        } else {
            assert_eq!(child.cancel_reason(), Some(reason));
            assert!(!handle.terminal_consumed_for_test());
            publish_terminal_result(sender.take().unwrap(), Ok(19));
            assert_eq!(block_on(handle.join(&caller)), Ok(19));
        }
    }
}

fn handle_with_barrier(
    task_id: TaskId,
    rx: oneshot::Receiver<Result<i32, JoinError>>,
    inner: Weak<RwLock<CxInner>>,
    barrier: std::sync::Arc<RetirementBarrier>,
) -> TaskHandle<i32> {
    TaskHandle {
        task_id,
        receiver: rx,
        inner,
        admitted: None,
        requested_cancel_reason: HandleCancelReason::Local(RwLock::new(None)),
        terminal_consumed: false,
        barrier,
    }
}

#[test]
fn destroyed_local_future_failure_survives_on_every_join_surface() {
    for error in [
        JoinError::Cancelled(CancelReason::shutdown()),
        JoinError::Panicked(PanicPayload::new("local owner destructor")),
    ] {
        for surface in 0..3 {
            let cx = test_cx();
            let (tx, rx) = task_result_channel::<i32>();
            let barrier = RetirementBarrier::pending();
            let mut handle = handle_with_barrier(
                TaskId::from_arena(ArenaIndex::new(42, 9)),
                rx,
                Weak::new(),
                std::sync::Arc::clone(&barrier),
            );
            // The task's Cx and typed result producer are already gone.
            drop(tx);
            barrier.publish_closed_error(error.clone());
            assert_eq!(handle.try_join(), Ok(None));
            let mut poll_cx = Context::from_waker(Waker::noop());
            assert!(handle.poll_join(&mut poll_cx).is_pending());
            assert!(
                std::pin::pin!(handle.join(&cx))
                    .as_mut()
                    .poll(&mut poll_cx)
                    .is_pending()
            );
            barrier.open_and_wake();
            let result = match surface {
                0 => handle
                    .try_join()
                    .map(|value| value.expect("terminal result")),
                1 => match handle.poll_join(&mut poll_cx) {
                    Poll::Ready(result) => result,
                    Poll::Pending => panic!("retired local task must resolve poll_join"),
                },
                _ => match std::pin::pin!(handle.join(&cx)).as_mut().poll(&mut poll_cx) {
                    Poll::Ready(result) => result,
                    Poll::Pending => panic!("retired local task must resolve join"),
                },
            };
            assert_eq!(result, Err(error.clone()), "join surface {surface}");
            assert_eq!(handle.try_join(), Err(JoinError::PolledAfterCompletion));
        }
    }
}

/// Native completion opens the barrier under the runtime lock and wakes after
/// it. In between, the result can be taken and a parked consumer can leave.
#[test]
fn a_committed_retirement_is_joinable_before_its_single_wake() {
    struct Wakes(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    for consumer_leaves in [false, true] {
        let (tx, rx) = task_result_channel::<i32>();
        let barrier = RetirementBarrier::pending();
        let mut handle = handle_with_barrier(
            TaskId::from_arena(ArenaIndex::new(42, 11)),
            rx,
            Weak::new(),
            Arc::clone(&barrier),
        );
        publish_terminal_result(tx, Ok(42));
        let wakes = Arc::new(Wakes(std::sync::atomic::AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        assert!(
            handle
                .poll_join(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(barrier.has_waker());

        barrier.open_committed(Time::ZERO);
        assert_eq!(wakes.0.load(Ordering::SeqCst), 0, "no wake under the lock");
        assert!(barrier.has_waker(), "the consumer is still owed its wake");
        assert_eq!(handle.try_join(), Ok(Some(42)));
        if consumer_leaves {
            drop(handle);
            assert!(
                !barrier.has_waker(),
                "a dropped handle takes its waker back"
            );
        }

        barrier.open_and_wake();
        barrier.open_and_wake();
        assert_eq!(
            wakes.0.load(Ordering::SeqCst),
            usize::from(!consumer_leaves)
        );
        assert!(!barrier.has_waker());
        assert!(barrier.register_and_is_open(&waker));
        assert!(!barrier.has_waker(), "an open barrier parks nobody");
    }
}

#[test]
fn closed_channel_fallback_does_not_replace_a_published_result() {
    let (tx, rx) = task_result_channel::<i32>();
    let barrier = RetirementBarrier::pending();
    let mut handle = handle_with_barrier(
        TaskId::from_arena(ArenaIndex::new(42, 10)),
        rx,
        Weak::new(),
        std::sync::Arc::clone(&barrier),
    );
    publish_terminal_result(tx, Ok(42));
    barrier.publish_closed_error(JoinError::Panicked(PanicPayload::new("fallback only")));
    barrier.open_and_wake();
    assert_eq!(handle.try_join(), Ok(Some(42)));
}

// br-asupersync-yhueis: a terminal result published before the scheduler
// retires the record must stay gated behind the retirement barrier, so a
// consumer cannot surface completion (and a joined owner cannot close its
// region) before the record commits. Deterministic: no runtime, no sleep.
#[test]
fn retirement_barrier_gates_terminal_until_opened_then_delivers_value() {
    init_test("retirement_barrier_gates_terminal_until_opened_then_delivers_value");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(41, 1));
    let (tx, rx) = task_result_channel::<i32>();
    let barrier = RetirementBarrier::pending();
    let mut handle = handle_with_barrier(
        task_id,
        rx,
        std::sync::Arc::downgrade(&cx.inner),
        std::sync::Arc::clone(&barrier),
    );

    // Producer publishes the terminal result up front (pre-retirement).
    publish_terminal_result(tx, Ok(42));

    let wakes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let waker = counting_waker(std::sync::Arc::clone(&wakes));
    let mut poll_cx = Context::from_waker(&waker);

    assert!(
        handle.poll_join(&mut poll_cx).is_pending(),
        "a received terminal must stay gated while the barrier is closed"
    );
    assert!(
        !handle.is_finished(),
        "gated result must not report finished"
    );
    assert!(
        matches!(handle.try_join(), Ok(None)),
        "try_join must report not-ready while gated, registration-free"
    );

    // Opening the barrier (as the scheduler does after the record commits)
    // wakes the parked consumer and releases the gated value unchanged.
    let before = wakes.load(std::sync::atomic::Ordering::SeqCst);
    barrier.open_and_wake();
    assert!(
        wakes.load(std::sync::atomic::Ordering::SeqCst) > before,
        "opening the barrier must wake the parked poll_join waker"
    );
    assert!(
        handle.is_finished(),
        "opened barrier with a result reports finished"
    );
    match handle.poll_join(&mut poll_cx) {
        Poll::Ready(Ok(value)) => assert_eq!(value, 42),
        other => panic!("expected the gated Ok(42) after open, got {other:?}"),
    }
    crate::test_complete!("retirement_barrier_gates_terminal_until_opened_then_delivers_value");
}

// br-asupersync-v8yh9s T1: the handle's poll_join and its join() futures
// share one barrier slot. A join() future dropped without registering
// (here never polled, its result already published) cleared the slot, so
// opening the barrier woke nobody and the poll_join waiter hung.
#[test]
fn a_dropped_join_future_keeps_the_handles_poll_join_registration() {
    init_test("a_dropped_join_future_keeps_the_handles_poll_join_registration");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(41, 7));
    let (tx, rx) = task_result_channel::<i32>();
    let barrier = RetirementBarrier::pending();
    let mut handle = handle_with_barrier(
        task_id,
        rx,
        std::sync::Arc::downgrade(&cx.inner),
        std::sync::Arc::clone(&barrier),
    );
    publish_terminal_result(tx, Ok(7));
    let wakes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let waker = counting_waker(std::sync::Arc::clone(&wakes));
    let mut poll_cx = Context::from_waker(&waker);
    assert!(handle.poll_join(&mut poll_cx).is_pending());

    drop(handle.join(&cx));
    barrier.open_and_wake();
    assert_eq!(
        wakes.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "opening the barrier must wake the poll_join waiter"
    );
    match handle.poll_join(&mut poll_cx) {
        Poll::Ready(Ok(value)) => assert_eq!(value, 7),
        other => panic!("expected Ok(7) after open, got {other:?}"),
    }
    crate::test_complete!("a_dropped_join_future_keeps_the_handles_poll_join_registration");
}

// br-asupersync-v8yh9s T2: dropping a join() future dropped its registered
// waker first, outside any unwind guard. A waker whose destructor panics
// unwound out of the drop before the drop-abort, so the task was not
// cancelled.
#[test]
fn a_panicking_waker_destructor_does_not_skip_the_join_drop_abort() {
    init_test("a_panicking_waker_destructor_does_not_skip_the_join_drop_abort");
    struct PanicsWhenDropped;
    // The destructor is the point of this waker, so Waker::noop() cannot
    // stand in for it.
    #[allow(clippy::manual_noop_waker)]
    impl std::task::Wake for PanicsWhenDropped {
        fn wake(self: std::sync::Arc<Self>) {}
    }
    impl Drop for PanicsWhenDropped {
        fn drop(&mut self) {
            panic!("waker destructor");
        }
    }
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(41, 8));
    let (_tx, rx) = task_result_channel::<i32>();
    let barrier = RetirementBarrier::pending();
    let mut handle = handle_with_barrier(
        task_id,
        rx,
        std::sync::Arc::downgrade(&cx.inner),
        std::sync::Arc::clone(&barrier),
    );
    let mut join = Box::pin(handle.join(&cx));
    {
        let waker = Waker::from(std::sync::Arc::new(PanicsWhenDropped));
        assert!(
            join.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
    }
    // The barrier now holds the waker's last reference.
    let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(join)));
    assert!(dropped.is_ok(), "the waker's panic must not unwind out");
    assert!(
        cx.is_cancel_requested(),
        "dropping an unfinished join() future still aborts its task"
    );
    crate::test_complete!("a_panicking_waker_destructor_does_not_skip_the_join_drop_abort");
}

// br-asupersync-v8yh9s T3: a waker registered after the barrier opened
// stayed in the slot (nothing takes it again), so every handle and join
// future had to lock the barrier on drop to clear it.
#[test]
fn an_open_barrier_never_stores_a_waker() {
    init_test("an_open_barrier_never_stores_a_waker");
    let barrier = RetirementBarrier::pending();
    barrier.open_and_wake();
    let waker = counting_waker(std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)));
    assert!(barrier.register_and_is_open(&waker));
    assert!(!barrier.has_waker());
    crate::test_complete!("an_open_barrier_never_stores_a_waker");
}

// An open barrier (standalone handle, admission denial, unwired paths) must
// deliver terminal results immediately, preserving v0.4.3 behavior.
#[test]
fn open_retirement_barrier_delivers_terminal_immediately() {
    init_test("open_retirement_barrier_delivers_terminal_immediately");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(42, 1));
    let (tx, rx) = task_result_channel::<i32>();
    let mut handle = handle_with_barrier(
        task_id,
        rx,
        std::sync::Arc::downgrade(&cx.inner),
        RetirementBarrier::open_now(),
    );
    publish_terminal_result(tx, Ok(7));
    let waker = Waker::noop();
    let mut poll_cx = Context::from_waker(waker);
    match handle.poll_join(&mut poll_cx) {
        Poll::Ready(Ok(value)) => assert_eq!(value, 7),
        other => panic!("an open barrier must deliver immediately, got {other:?}"),
    }
    crate::test_complete!("open_retirement_barrier_delivers_terminal_immediately");
}

#[test]
fn poll_join_closed_channel_maps_to_cancelled_with_context_reason() {
    init_test("poll_join_closed_channel_maps_to_cancelled_with_context_reason");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(15, 2));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let mut handle = TaskHandle::new(task_id, rx, std::sync::Arc::downgrade(&cx.inner));

    handle.abort_with_reason(CancelReason::timeout());
    drop(tx);

    let waker = Waker::noop();
    let mut poll_cx = Context::from_waker(waker);
    let closed = handle.poll_join(&mut poll_cx);
    crate::assert_with_log!(
        matches!(
            closed,
            Poll::Ready(Err(JoinError::Cancelled(CancelReason {
                kind: CancelKind::Timeout,
                ..
            })))
        ),
        "closed join channel preserves the requested cancel reason",
        "Poll::Ready(Err(JoinError::Cancelled(Timeout)))",
        format!("{closed:?}")
    );

    let repoll = handle.poll_join(&mut poll_cx);
    crate::assert_with_log!(
        matches!(repoll, Poll::Ready(Err(JoinError::PolledAfterCompletion))),
        "closed poll_join repoll fails closed",
        "Poll::Ready(Err(JoinError::PolledAfterCompletion))",
        format!("{repoll:?}")
    );
    crate::test_complete!("poll_join_closed_channel_maps_to_cancelled_with_context_reason");
}

#[test]
fn task_handle_snapshot_scrubs_ids() {
    init_test("task_handle_snapshot_scrubs_ids");
    let cx = test_cx();
    let task_id = TaskId::from_arena(ArenaIndex::new(24, 4));
    let (tx, rx) = oneshot::channel::<Result<i32, JoinError>>();
    let mut handle = TaskHandle::new(task_id, rx, std::sync::Weak::new());

    let pending = task_handle_snapshot(&handle);
    tx.send(&cx, Ok(7)).expect("send");
    let joined = handle.try_join();
    assert_eq!(joined, Ok(Some(7)));
    let consumed = task_handle_snapshot(&handle);

    insta::assert_json_snapshot!(
        "task_handle_scrubbed_ids",
        scrub_task_handle_ids(json!({
            "pending": pending,
            "consumed": consumed,
        }))
    );
    crate::test_complete!("task_handle_snapshot_scrubs_ids");
}

#[cfg(feature = "full-runtime")]
struct CapturedHandleFixture {
    cx: Cx<cap::All>,
    trace: crate::trace::TraceBufferHandle,
    handle: TaskHandle<()>,
    _sender: oneshot::Sender<Result<(), JoinError>>,
}

#[cfg(feature = "full-runtime")]
fn captured_handle_fixture() -> CapturedHandleFixture {
    let cx = test_cx();
    let trace = crate::trace::TraceBufferHandle::new(32);
    trace.enable_cancellation_publications();
    // Install the primary-context marker directly for these publication-unit
    // checks. Actual worker admission and replay are covered by the native
    // schedule capture integration target.
    cx.inner.write().native_cancel_capture = Some(trace.clone());
    let (sender, receiver) = oneshot::channel();
    let handle = TaskHandle::new(cx.task_id(), receiver, Arc::downgrade(&cx.inner));
    CapturedHandleFixture {
        cx,
        trace,
        handle,
        _sender: sender,
    }
}

#[cfg(feature = "full-runtime")]
#[test]
fn handle_capture_keeps_first_reason_and_budget_but_refuses_strengthening() {
    let fixture = captured_handle_fixture();
    let reason = CancelReason::user("captured abort");
    fixture.handle.abort_with_reason(reason.clone());
    assert_eq!(fixture.cx.cancel_reason(), Some(reason.clone()));

    let (events, _, _, publications) = fixture.trace.snapshot_with_cancellation_publications();
    assert_eq!(events.len(), 1);
    assert_eq!(publications.dropped_spans, 0);
    assert_eq!(publications.spans.len(), 1);
    let span = &publications.spans[0];
    assert_eq!(span.task, fixture.cx.task_id());
    assert_eq!(span.request_sequence, Some(events[0].seq));
    assert_eq!(span.cleanup_budget, Some(reason.cleanup_budget()));
    assert!(span.start_sequence < events[0].seq);
    assert!(span.end_sequence.is_some_and(|end| events[0].seq < end));
    assert!(!span.unsupported_mutation);
    assert!(matches!(
        &events[0].data,
        crate::trace::TraceData::Cancel { task, region, reason: captured }
            if *task == fixture.cx.task_id()
                && *region == fixture.cx.region_id()
                && captured == &reason
    ));

    fixture.handle.abort_with_reason(reason);
    let (repeated, _, _, publications) = fixture.trace.snapshot_with_cancellation_publications();
    assert_eq!(repeated, events, "an equal repeat is not a second request");
    assert_eq!(publications.spans.len(), 1);
    assert_eq!(publications.dropped_spans, 0);

    fixture.handle.abort_with_reason(CancelReason::shutdown());
    assert!(
        fixture
            .cx
            .cancel_reason()
            .unwrap()
            .is_kind(CancelKind::Shutdown)
    );
    let (strengthened, _, _, publications) =
        fixture.trace.snapshot_with_cancellation_publications();
    assert_eq!(
        strengthened, events,
        "strengthening must not invent a first request"
    );
    assert_eq!(publications.spans.len(), 2);
    assert!(publications.spans[1].unsupported_mutation);
    assert!(publications.spans[1].request_sequence.is_none());
}

#[cfg(feature = "full-runtime")]
#[test]
fn handle_capture_does_not_rewrite_a_retired_context_history() {
    let fixture = captured_handle_fixture();
    let retired = fixture.cx.inner.write().take_cancel_wakers();
    drop(retired);

    fixture.handle.abort_with_reason(CancelReason::shutdown());
    assert!(fixture.cx.is_cancel_requested());
    let (events, _, _, publications) = fixture.trace.snapshot_with_cancellation_publications();
    assert!(events.is_empty());
    assert!(publications.spans.is_empty());
    assert_eq!(publications.dropped_spans, 0);
    assert!(fixture.cx.inner.read().cancel_waker_registry_closed);
}

#[cfg(feature = "full-runtime")]
#[test]
fn handle_abort_and_join_drop_inside_a_trace_builder_preserve_cancellation() {
    for drop_join in [false, true] {
        let (sent, received) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut fixture = captured_handle_fixture();
                let trace = fixture.trace.clone();
                let task = fixture.cx.task_id();
                let region = fixture.cx.region_id();
                let observer = test_cx();
                // record_event deliberately holds the trace mutex while its
                // public builder runs. Reentering abort must not acquire that
                // mutex recursively or leave cancellation unpublished.
                trace.record_event(|seq| {
                    if drop_join {
                        let mut joined = Box::pin(fixture.handle.join(&observer));
                        let mut context = Context::from_waker(Waker::noop());
                        assert!(joined.as_mut().poll(&mut context).is_pending());
                        drop(joined);
                    } else {
                        fixture.handle.abort();
                    }
                    crate::trace::TraceEvent::spawn(seq, Time::ZERO, task, region)
                });
                assert!(fixture.cx.is_cancel_requested());
                assert!(
                    fixture
                        .cx
                        .cancel_reason()
                        .unwrap()
                        .is_kind(CancelKind::User)
                );
                let (_, _, _, publications) = trace.snapshot_with_cancellation_publications();
                assert!(
                    publications.dropped_spans > 0,
                    "unrecordable publication must prevent strict cancellation replay"
                );
            }));
            let _ = sent.send(result);
        });
        // This is a deadlock watchdog; the builder itself is the exact lock
        // ownership witness, with no scheduling delay used as evidence.
        let result = received
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("abort and join drop must not wait on an owned trace mutex");
        worker.join().unwrap();
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    }
}

// ============================================================================
// #110 (br-asupersync-yhueis): Pending handle retirement-barrier ordering
// across mailbox admission (Send + local), denial, panic, pre-publication
// cancellation, arena slot reuse, and negative-control schedule minimization.
// ============================================================================

#[test]
fn pending_handle_created_before_barrier_publication_gates_until_scheduler_retirement_in_lab_and_mailbox()
 {
    use crate::lab::{LabConfig, LabRuntime};
    use crate::runtime::spawn_mailbox::{
        AdmittedTaskSlot, LocalSpawnRequest, SpawnMailbox, SpawnRequest,
    };
    use crate::runtime::state::{
        AdmissionRegionTarget, AdmissionTaskTarget, LocalSpawnAdmission, SpawnAdmission,
    };

    init_test(
        "pending_handle_created_before_barrier_publication_gates_until_scheduler_retirement_in_lab_and_mailbox",
    );

    // Exercise BOTH Send mailbox admission (LabRuntime) and !Send local mailbox
    // admission when AdmittedTaskSlot starts WITHOUT a pre-installed barrier.
    for local in [false, true] {
        let mut lab = LabRuntime::new(LabConfig::new(110 + u64::from(local)));
        let root = lab.state.create_root_region(Budget::INFINITE);
        let provisional = SpawnMailbox::new().allocate_task_id();
        // Deliberately NO `.with_retirement_barrier(...)` before TaskHandle::new_pending!
        let slot = Arc::new(AdmittedTaskSlot::new());
        let (tx, mut handle) = pending_task_handle_channel::<u64>(provisional, Arc::clone(&slot));
        let (tx_join_fut, mut handle_for_join_fut) =
            pending_task_handle_channel::<u64>(provisional, Arc::clone(&slot));

        // Construct a JoinFuture BEFORE admission has published any barrier on `slot`.
        let observer_cx = test_cx();
        let mut pre_admission_join = Box::pin(handle_for_join_fut.join(&observer_cx));
        let shared_tx = Arc::new(parking_lot::Mutex::new(Some((tx, tx_join_fut))));
        let factory_tx = Arc::clone(&shared_tx);

        let (task_id, mut local_stored) = if local {
            let _worker = crate::runtime::scheduler::three_lane::ScopedWorkerId::new(0);
            let request = LocalSpawnRequest {
                task_id: provisional,
                region: root,
                budget: Budget::INFINITE,
                factory: Box::new(move |_cx| {
                    Box::pin(async move {
                        if let Some((tx1, tx2)) = factory_tx.lock().take() {
                            publish_terminal_result(tx1, Ok(42));
                            publish_terminal_result(tx2, Ok(42));
                        }
                        crate::types::Outcome::Ok(())
                    })
                }),
                on_unadmitted_cancel: None,
                on_admission_error: None,
                pending_reservation: None,
                admitted_slot: Some(Arc::clone(&slot)),
            };
            match lab.state.admit_local_spawn_request_in(
                request,
                &mut AdmissionTaskTarget::Embedded,
                &AdmissionRegionTarget::Embedded,
            ) {
                LocalSpawnAdmission::Admitted {
                    task_id,
                    stored,
                    cancel_publication,
                    spawn_effects,
                    ..
                } => {
                    let (wakes, effects) =
                        cancel_publication.publish_with_spawn_effects(spawn_effects, |_| {});
                    if let Some(effects) = effects {
                        effects.dispatch();
                    }
                    wakes.dispatch();
                    (task_id, Some(stored))
                }
                LocalSpawnAdmission::Denied { .. } => panic!("local admission unexpectedly denied"),
            }
        } else {
            let request = SpawnRequest::new_with_factory(
                provisional,
                root,
                Budget::INFINITE,
                Box::new(move |_cx| {
                    Box::pin(async move {
                        if let Some((tx1, tx2)) = factory_tx.lock().take() {
                            publish_terminal_result(tx1, Ok(42));
                            publish_terminal_result(tx2, Ok(42));
                        }
                        crate::types::Outcome::Ok(())
                    })
                }),
            )
            .with_admitted_slot(Arc::clone(&slot));
            match lab.state.admit_spawn_request(request.into_parts()) {
                SpawnAdmission::Admitted {
                    task_id,
                    cancel_publication,
                    spawn_effects,
                    ..
                } => {
                    let (wakes, effects) =
                        cancel_publication.publish_with_spawn_effects(spawn_effects, |_| {});
                    if let Some(effects) = effects {
                        effects.dispatch();
                    }
                    wakes.dispatch();
                    (task_id, None)
                }
                SpawnAdmission::Denied { .. } => panic!("send admission unexpectedly denied"),
            }
        };

        // Admission MUST have published a canonical closed RetirementBarrier into both
        // the slot and CxInner before the task is ever polled.
        let slot_barrier = slot
            .retirement_barrier()
            .expect("admission must publish canonical retirement barrier onto slot");
        let cx_barrier = lab
            .state
            .task(task_id)
            .and_then(|record| record.cx_inner.as_ref())
            .and_then(|inner| inner.read().retirement_barrier.clone())
            .expect("admission must install canonical retirement barrier onto CxInner");
        assert!(
            Arc::ptr_eq(&slot_barrier, &cx_barrier),
            "slot and CxInner must share the exact canonical RetirementBarrier"
        );
        assert!(!slot_barrier.is_open(), "barrier must start closed");

        // Step 1: Execute the stored future so it delivers its terminal result,
        // then PAUSE before scheduler retirement (`task_completed` + `open_and_wake`).
        let mut noop_cx = Context::from_waker(Waker::noop());
        if let Some(mut stored) = local_stored.take() {
            assert!(stored.poll(&mut noop_cx).is_ready());
        } else {
            let stored = lab
                .state
                .get_stored_future(task_id)
                .expect("admitted send task must have stored future");
            assert!(stored.poll(&mut noop_cx).is_ready());
        }

        // Pause point: result IS published in the channel, record IS NOT retired yet.
        assert!(
            lab.state.task(task_id).is_some(),
            "task record must still exist before scheduler retirement"
        );
        assert!(
            handle.terminal_published(),
            "terminal result must already sit in the oneshot channel"
        );
        assert!(
            !handle.is_finished(),
            "pending handle MUST NOT report finished before scheduler retirement (local={local})"
        );
        assert_eq!(
            handle.try_join(),
            Ok(None),
            "try_join MUST NOT consume result before scheduler retirement (local={local})"
        );

        let poll_wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let poll_waker = counting_waker(Arc::clone(&poll_wakes));
        let mut poll_cx = Context::from_waker(&poll_waker);
        assert!(
            handle.poll_join(&mut poll_cx).is_pending(),
            "poll_join MUST stay Pending before scheduler retirement (local={local})"
        );

        let join_wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let join_waker = counting_waker(Arc::clone(&join_wakes));
        let mut join_poll_cx = Context::from_waker(&join_waker);
        assert!(
            pre_admission_join
                .as_mut()
                .poll(&mut join_poll_cx)
                .is_pending(),
            "JoinFuture constructed BEFORE admission MUST dynamically observe the canonical barrier (local={local})"
        );
        // Re-park `handle` last so its waker receives the single retirement wake cleanly.
        // Drop `pre_admission_join` cleanly (result is already published so no drop-abort).
        drop(pre_admission_join);
        assert!(handle.poll_join(&mut poll_cx).is_pending());
        assert_eq!(
            poll_wakes.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no wake before scheduler retirement"
        );

        // Step 2: Complete scheduler retirement (same sequence as LabRuntime::step / ThreeLaneWorker).
        let _ = lab.state.task_completed(task_id);
        assert!(
            lab.state.task(task_id).is_none(),
            "task record must be retired before barrier opens"
        );
        slot_barrier.open_and_wake();

        assert_eq!(
            poll_wakes.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "retirement must deliver exactly one wake (no double wake, local={local})"
        );
        assert!(handle.is_finished());
        assert_eq!(handle.poll_join(&mut poll_cx), Poll::Ready(Ok(42)));
        assert_eq!(
            handle_for_join_fut.try_join(),
            Ok(Some(42)),
            "second handle sharing the same canonical barrier also unblocks cleanly"
        );
    }

    crate::test_complete!(
        "pending_handle_created_before_barrier_publication_gates_until_scheduler_retirement_in_lab_and_mailbox"
    );
}

#[test]
fn pending_handle_denial_and_unadmitted_cancel_never_strand_even_if_callback_omits_barrier_open() {
    use crate::runtime::spawn_mailbox::{
        AdmittedTaskSlot, LocalSpawnRequest, SpawnMailbox, SpawnRequest,
    };
    use crate::runtime::state::SpawnError;

    init_test(
        "pending_handle_denial_and_unadmitted_cancel_never_strand_even_if_callback_omits_barrier_open",
    );

    let mailbox = SpawnMailbox::new();

    for (local, is_cancel) in [(false, true), (false, false), (true, true), (true, false)] {
        let provisional = mailbox.allocate_task_id();
        let barrier = RetirementBarrier::pending();
        let slot = Arc::new(AdmittedTaskSlot::new().with_retirement_barrier(Arc::clone(&barrier)));
        let (tx, mut handle) = pending_task_handle_channel::<u64>(provisional, Arc::clone(&slot));

        // Park a consumer BEFORE denial/cancellation resolves.
        let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let waker = counting_waker(Arc::clone(&wakes));
        let mut poll_cx = Context::from_waker(&waker);
        assert!(handle.poll_join(&mut poll_cx).is_pending());

        // Intentionally omit `barrier.open_and_wake()` in the callback (and simulate
        // callback panic on the denial path) to verify `resolve_cancelled`/`resolve_failed`
        // open the barrier as a fail-safe backstop so joins can never strand.
        let shared_tx = Arc::new(parking_lot::Mutex::new(Some(tx)));
        let tx_cancel = Arc::clone(&shared_tx);
        let tx_error = Arc::clone(&shared_tx);

        if local {
            let req = LocalSpawnRequest {
                task_id: provisional,
                region: crate::types::RegionId::new_for_test(1, 0),
                budget: Budget::INFINITE,
                factory: Box::new(|_| panic!("denied local factory must never run")),
                on_unadmitted_cancel: Some(Box::new(move |reason| {
                    if let Some(tx) = tx_cancel.lock().take() {
                        publish_terminal_result(tx, Err(JoinError::Cancelled(reason)));
                    }
                    // Deliberately omits barrier.open_and_wake()!
                })),
                on_admission_error: Some(Box::new(move |err| {
                    if let Some(tx) = tx_error.lock().take() {
                        let mut reason = CancelReason::user("admission denied");
                        reason.message = Some(err.to_string());
                        publish_terminal_result(tx, Err(JoinError::Cancelled(reason)));
                    }
                    // Deliberately omits barrier.open_and_wake()!
                })),
                pending_reservation: None,
                admitted_slot: Some(Arc::clone(&slot)),
            };
            if is_cancel {
                req.resolve_cancelled(CancelReason::user("pre-admission cancel"));
            } else {
                req.resolve_failed(SpawnError::RuntimeUnavailable);
            }
        } else {
            let req = SpawnRequest::new_with_factory(
                provisional,
                crate::types::RegionId::new_for_test(1, 0),
                Budget::INFINITE,
                Box::new(|_| panic!("denied send factory must never run")),
            )
            .with_admitted_slot(Arc::clone(&slot))
            .with_unadmitted_cancel(Box::new(move |reason| {
                if let Some(tx) = tx_cancel.lock().take() {
                    publish_terminal_result(tx, Err(JoinError::Cancelled(reason)));
                }
            }))
            .with_admission_error_slot(Box::new(move |err| {
                if let Some(tx) = tx_error.lock().take() {
                    let mut reason = CancelReason::user("admission denied");
                    reason.message = Some(err.to_string());
                    publish_terminal_result(tx, Err(JoinError::Cancelled(reason)));
                }
            }));
            if is_cancel {
                req.resolve_cancelled(CancelReason::user("pre-admission cancel"));
            } else {
                req.into_parts()
                    .resolve_failed(SpawnError::RuntimeUnavailable);
            }
        }

        assert!(
            barrier.is_open(),
            "backstop must open pre-installed barrier on denial/cancel (local={local}, is_cancel={is_cancel})"
        );
        assert_eq!(
            wakes.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "denial/cancel must deliver exactly one wake (no double wake, no strand)"
        );
        assert!(matches!(
            handle.poll_join(&mut poll_cx),
            Poll::Ready(Err(JoinError::Cancelled(_)))
        ));
    }

    crate::test_complete!(
        "pending_handle_denial_and_unadmitted_cancel_never_strand_even_if_callback_omits_barrier_open"
    );
}

#[test]
fn pending_handle_slot_reuse_panic_and_pre_pub_cancel_preserve_generation_and_single_wake() {
    use crate::lab::{LabConfig, LabRuntime};
    use crate::runtime::spawn_mailbox::{AdmittedTaskSlot, SpawnMailbox, SpawnRequest};
    use crate::runtime::state::SpawnAdmission;

    init_test(
        "pending_handle_slot_reuse_panic_and_pre_pub_cancel_preserve_generation_and_single_wake",
    );

    let mut lab = LabRuntime::new(LabConfig::new(220));
    let root = lab.state.create_root_region(Budget::INFINITE);
    let mailbox = SpawnMailbox::new();

    // Helper: admit a pending mailbox task with an unbarriered AdmittedTaskSlot::new(),
    // optionally pre-aborting BEFORE admission publication.
    let admit_raw_mailbox = |lab: &mut LabRuntime,
                             result_to_send: Result<u64, JoinError>,
                             pre_abort: bool|
     -> (TaskId, TaskHandle<u64>, Arc<RetirementBarrier>) {
        let provisional = mailbox.allocate_task_id();
        let slot = Arc::new(AdmittedTaskSlot::new());
        let (tx, handle) = pending_task_handle_channel::<u64>(provisional, Arc::clone(&slot));
        if pre_abort {
            handle.abort_with_reason(CancelReason::user("pre-pub-abort"));
        }
        let shared_tx = Arc::new(parking_lot::Mutex::new(Some((tx, result_to_send))));
        let factory_tx = Arc::clone(&shared_tx);
        let req = SpawnRequest::new_with_factory(
            provisional,
            root,
            Budget::INFINITE,
            Box::new(move |cx| {
                Box::pin(async move {
                    if let Some((tx, res)) = factory_tx.lock().take() {
                        if cx.is_cancel_requested() {
                            let reason = cx
                                .cancel_reason()
                                .unwrap_or_else(|| CancelReason::user("cancelled"));
                            publish_terminal_result(tx, Err(JoinError::Cancelled(reason)));
                            return crate::types::Outcome::Cancelled(CancelReason::user(
                                "cancelled",
                            ));
                        }
                        let is_panic = matches!(&res, Err(JoinError::Panicked(_)));
                        publish_terminal_result(tx, res);
                        if is_panic {
                            return crate::types::Outcome::Panicked(
                                crate::types::PanicPayload::new("simulated panic"),
                            );
                        }
                    }
                    crate::types::Outcome::Ok(())
                })
            }),
        )
        .with_admitted_slot(Arc::clone(&slot));

        let SpawnAdmission::Admitted {
            task_id,
            cancel_publication,
            spawn_effects,
            ..
        } = lab.state.admit_spawn_request(req.into_parts())
        else {
            panic!("expected admission");
        };
        let (wakes, effects) = cancel_publication.publish_with_spawn_effects(spawn_effects, |_| {});
        if let Some(effects) = effects {
            effects.dispatch();
        }
        wakes.dispatch();
        let barrier = slot
            .retirement_barrier()
            .expect("admission must publish canonical barrier");
        (task_id, handle, barrier)
    };

    let mut noop_cx = Context::from_waker(Waker::noop());

    // Generation 0: normal completion Ok(100)
    let (id_g0, mut handle_g0, barrier_g0) = admit_raw_mailbox(&mut lab, Ok(100), false);
    assert!(
        lab.state
            .get_stored_future(id_g0)
            .unwrap()
            .poll(&mut noop_cx)
            .is_ready()
    );
    let wakes_g0 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let waker_g0 = counting_waker(Arc::clone(&wakes_g0));
    let mut cx_g0 = Context::from_waker(&waker_g0);
    assert!(handle_g0.poll_join(&mut cx_g0).is_pending());
    let _ = lab.state.task_completed(id_g0);
    barrier_g0.open_and_wake();
    assert_eq!(wakes_g0.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(handle_g0.poll_join(&mut cx_g0), Poll::Ready(Ok(100)));

    // Generation 1: reuses the freed arena slot index with incremented generation, PANICS!
    let (id_g1, mut handle_g1, barrier_g1) = admit_raw_mailbox(
        &mut lab,
        Err(JoinError::Panicked(crate::types::PanicPayload::new(
            "gen1 boom",
        ))),
        false,
    );
    assert_eq!(
        id_g1.arena_index().index(),
        id_g0.arena_index().index(),
        "arena must reuse G0's freed slot index for G1"
    );
    assert!(
        id_g1.arena_index().generation() > id_g0.arena_index().generation(),
        "generation must strictly advance on slot reuse"
    );
    assert!(
        lab.state
            .get_stored_future(id_g1)
            .unwrap()
            .poll(&mut noop_cx)
            .is_ready()
    );
    // Pause G1 after panic publication and before scheduler retirement:
    // G0 handle must report PolledAfterCompletion (never G1), G1 must stay gated!
    assert_eq!(
        handle_g0.try_join(),
        Err(JoinError::PolledAfterCompletion),
        "old generation handle must never observe reused slot's result"
    );
    let wakes_g1 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let waker_g1 = counting_waker(Arc::clone(&wakes_g1));
    let mut cx_g1 = Context::from_waker(&waker_g1);
    assert!(!handle_g1.is_finished());
    assert!(handle_g1.poll_join(&mut cx_g1).is_pending());
    let _ = lab.state.task_completed(id_g1);
    barrier_g1.open_and_wake();
    assert_eq!(wakes_g1.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        wakes_g0.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "G1 retirement must not spuriously wake G0"
    );
    assert!(matches!(
        handle_g1.poll_join(&mut cx_g1),
        Poll::Ready(Err(JoinError::Panicked(_)))
    ));

    // Generation 2: reuses the same arena slot again, cancelled BEFORE publication!
    let (id_g2, mut handle_g2, barrier_g2) = admit_raw_mailbox(&mut lab, Ok(300), true);
    assert_eq!(id_g2.arena_index().index(), id_g0.arena_index().index());
    assert!(id_g2.arena_index().generation() > id_g1.arena_index().generation());
    assert!(
        lab.state
            .get_stored_future(id_g2)
            .unwrap()
            .poll(&mut noop_cx)
            .is_ready()
    );
    let wakes_g2 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let waker_g2 = counting_waker(Arc::clone(&wakes_g2));
    let mut cx_g2 = Context::from_waker(&waker_g2);
    assert!(!handle_g2.is_finished());
    assert!(handle_g2.poll_join(&mut cx_g2).is_pending());
    let _ = lab.state.task_completed(id_g2);
    barrier_g2.open_and_wake();
    assert_eq!(wakes_g2.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(matches!(
        handle_g2.poll_join(&mut cx_g2),
        Poll::Ready(Err(JoinError::Cancelled(_)))
    ));

    crate::test_complete!(
        "pending_handle_slot_reuse_panic_and_pre_pub_cancel_preserve_generation_and_single_wake"
    );
}

#[test]
fn pending_handle_retirement_oracle_detects_bypass_and_minimizes_schedule() {
    use crate::lab::{LabConfig, LabRuntime};
    use crate::runtime::spawn_mailbox::{AdmittedTaskSlot, SpawnMailbox, SpawnRequest};
    use crate::runtime::state::SpawnAdmission;

    init_test("pending_handle_retirement_oracle_detects_bypass_and_minimizes_schedule");

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ScheduleOp {
        Admit(usize),
        DeliverResult(usize),
        PollJoin(usize),
        BypassBarrierBeforeRetirement(usize),
        RetireRecord(usize),
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct PrematureJoinViolation {
        logical_task: usize,
        task_id: TaskId,
        join_step: usize,
        retired_step: Option<usize>,
    }

    /// Executes a deterministic schedule of mailbox-admitted tasks inside `LabRuntime`
    /// and checks the retirement-ordering invariant: no admitted task's `TaskHandle`
    /// may observe a terminal join result before its `TaskRecord` is retired.
    fn replay_and_check(ops: &[ScheduleOp]) -> Result<(), PrematureJoinViolation> {
        let mut lab = LabRuntime::new(LabConfig::new(330));
        let root = lab.state.create_root_region(Budget::INFINITE);
        let mailbox = SpawnMailbox::new();
        let mut noop_cx = Context::from_waker(Waker::noop());

        struct SlotState {
            task_id: TaskId,
            handle: TaskHandle<u64>,
            barrier: Arc<RetirementBarrier>,
            retired_step: Option<usize>,
        }

        let mut tasks: std::collections::BTreeMap<usize, SlotState> =
            std::collections::BTreeMap::new();

        for (step, &op) in ops.iter().enumerate() {
            match op {
                ScheduleOp::Admit(logical) => {
                    let provisional = mailbox.allocate_task_id();
                    let slot = Arc::new(AdmittedTaskSlot::new());
                    let (tx, handle) =
                        pending_task_handle_channel::<u64>(provisional, Arc::clone(&slot));
                    let shared_tx = Arc::new(parking_lot::Mutex::new(Some(tx)));
                    let factory_tx = Arc::clone(&shared_tx);
                    let req = SpawnRequest::new_with_factory(
                        provisional,
                        root,
                        Budget::INFINITE,
                        Box::new(move |_cx| {
                            Box::pin(async move {
                                if let Some(tx) = factory_tx.lock().take() {
                                    publish_terminal_result(tx, Ok(logical as u64));
                                }
                                crate::types::Outcome::Ok(())
                            })
                        }),
                    )
                    .with_admitted_slot(Arc::clone(&slot));
                    let SpawnAdmission::Admitted {
                        task_id,
                        cancel_publication,
                        spawn_effects,
                        ..
                    } = lab.state.admit_spawn_request(req.into_parts())
                    else {
                        panic!("expected admission");
                    };
                    let (wakes, effects) =
                        cancel_publication.publish_with_spawn_effects(spawn_effects, |_| {});
                    if let Some(effects) = effects {
                        effects.dispatch();
                    }
                    wakes.dispatch();
                    let barrier = slot
                        .retirement_barrier()
                        .expect("admission publishes canonical barrier");
                    tasks.insert(
                        logical,
                        SlotState {
                            task_id,
                            handle,
                            barrier,
                            retired_step: None,
                        },
                    );
                }
                ScheduleOp::DeliverResult(logical) => {
                    if let Some(st) = tasks.get(&logical)
                        && let Some(stored) = lab.state.get_stored_future(st.task_id)
                    {
                        let _ = stored.poll(&mut noop_cx);
                    }
                }
                ScheduleOp::BypassBarrierBeforeRetirement(logical) => {
                    // Explicit negative-control fault injection: open the barrier
                    // while the TaskRecord is still live and unretired.
                    if let Some(st) = tasks.get(&logical) {
                        st.barrier.open_and_wake();
                    }
                }
                ScheduleOp::PollJoin(logical) => {
                    if let Some(st) = tasks.get_mut(&logical)
                        && let Poll::Ready(Ok(_)) = st.handle.poll_join(&mut noop_cx)
                        && st.retired_step.is_none()
                    {
                        return Err(PrematureJoinViolation {
                            logical_task: logical,
                            task_id: st.task_id,
                            join_step: step,
                            retired_step: st.retired_step,
                        });
                    }
                }
                ScheduleOp::RetireRecord(logical) => {
                    if let Some(st) = tasks.get_mut(&logical)
                        && st.retired_step.is_none()
                    {
                        let _ = lab.state.task_completed(st.task_id);
                        st.retired_step = Some(step);
                        st.barrier.open_and_wake();
                    }
                }
            }
        }
        Ok(())
    }

    /// Deterministic delta-minimizer over schedule ops: repeatedly drops any op
    /// whose removal still reproduces the oracle violation until 1-minimal.
    fn minimize_schedule(failing: &[ScheduleOp]) -> Vec<ScheduleOp> {
        let mut current = failing.to_vec();
        assert!(
            replay_and_check(&current).is_err(),
            "input schedule must fail oracle"
        );
        let mut changed = true;
        while changed {
            changed = false;
            let mut i = 0;
            while i < current.len() {
                let mut candidate = current.clone();
                candidate.remove(i);
                if replay_and_check(&candidate).is_err() {
                    current = candidate;
                    changed = true;
                } else {
                    i += 1;
                }
            }
        }
        current
    }

    // 1. Positive control (canonical barrier ordering, zero bypass): MUST PASS!
    let clean_schedule = vec![
        ScheduleOp::Admit(0),
        ScheduleOp::Admit(1),
        ScheduleOp::DeliverResult(0),
        ScheduleOp::PollJoin(0),
        ScheduleOp::DeliverResult(1),
        ScheduleOp::PollJoin(1),
        ScheduleOp::RetireRecord(0),
        ScheduleOp::PollJoin(0),
        ScheduleOp::RetireRecord(1),
        ScheduleOp::PollJoin(1),
    ];
    assert_eq!(
        replay_and_check(&clean_schedule),
        Ok(()),
        "canonical retirement ordering must pass oracle with zero mismatches"
    );

    // 2. Negative control: inject retirement bypass on task 2 amid 3 distractor tasks!
    let failing_schedule = vec![
        ScheduleOp::Admit(0),
        ScheduleOp::Admit(1),
        ScheduleOp::Admit(2),
        ScheduleOp::DeliverResult(0),
        ScheduleOp::RetireRecord(0),
        ScheduleOp::PollJoin(0),
        ScheduleOp::DeliverResult(1),
        ScheduleOp::DeliverResult(2),
        ScheduleOp::BypassBarrierBeforeRetirement(2),
        ScheduleOp::PollJoin(1),
        ScheduleOp::PollJoin(2),
        ScheduleOp::RetireRecord(1),
        ScheduleOp::RetireRecord(2),
    ];
    let err = replay_and_check(&failing_schedule)
        .expect_err("oracle MUST detect retirement bypass for admitted task 2");
    assert_eq!(err.logical_task, 2);
    assert_eq!(err.retired_step, None);

    // 3. Minimize the failing schedule and verify the minimal counterexample!
    let minimized = minimize_schedule(&failing_schedule);
    assert!(
        minimized.len() < failing_schedule.len(),
        "minimizer must shrink schedule ({} -> {})",
        failing_schedule.len(),
        minimized.len()
    );
    assert_eq!(
        minimized,
        vec![
            ScheduleOp::Admit(2),
            ScheduleOp::DeliverResult(2),
            ScheduleOp::BypassBarrierBeforeRetirement(2),
            ScheduleOp::PollJoin(2),
        ],
        "minimized schedule must isolate the exact 4-step premature-join counterexample"
    );
    assert_eq!(
        replay_and_check(&minimized)
            .expect_err("minimized schedule must still fail oracle")
            .logical_task,
        2
    );

    crate::test_complete!("pending_handle_retirement_oracle_detects_bypass_and_minimizes_schedule");
}
