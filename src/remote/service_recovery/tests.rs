//! Regression tests for the local rejection-recovery publication boundary.
//! Bead: asupersync-bi2462.125. Fixed clocks and request bytes; no wall sleeps.

#![allow(clippy::pedantic, clippy::nursery)]

use super::*;
use crate::cx::Cx;
use crate::remote::{
    ComputationName, IdempotencyKey, RemoteInput, RemoteServiceIdempotencyAdmission,
    RemoteServiceTerminalCommit, RemoteTaskId,
};
use crate::server::{ConnectionManager, ShutdownSignal};
use crate::time::{TimeSource, TimerDriver, TimerDriverHandle, VirtualClock};
use crate::types::{Budget, CancelKind, CancelReason, RegionId, TaskId};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

fn context(timer: Option<TimerDriverHandle>) -> Cx {
    Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(0, 1),
        Budget::INFINITE,
        None,
        None,
        None,
        timer,
        None,
    )
}

fn request() -> SpawnRequest {
    SpawnRequest {
        remote_task_id: RemoteTaskId::from_raw(7),
        computation: ComputationName::new("recovery.record"),
        input: RemoteInput::new(vec![1, 2, 3]),
        lease: Duration::from_secs(30),
        idempotency_key: IdempotencyKey::from_raw(19),
        budget: None,
        origin_node: NodeId::new("recovery-peer"),
        origin_region: RegionId::new_for_test(1, 1),
        origin_task: TaskId::new_for_test(2, 1),
    }
}

fn operator(state: &Arc<RemoteServiceIdempotency>) -> RemoteComputationServiceHandle {
    let signal = ShutdownSignal::new();
    RemoteComputationServiceHandle {
        shutdown_signal: signal.clone(),
        connections: ConnectionManager::new(None, signal),
        drain_timeout: Duration::from_secs(1),
        peer_admission: None,
        tls_admission: None,
        idempotency: Arc::downgrade(state),
    }
}

fn reject(
    state: &RemoteServiceIdempotency,
    cx: &Cx,
    peer: &NodeId,
    request: &SpawnRequest,
    now: Time,
    frame_limit: usize,
    session_envelope: bool,
) {
    assert!(matches!(
        state.admit(peer, request, now),
        RemoteServiceIdempotencyAdmission::Execute
    ));
    let reservation = state.protect_in_flight(cx, peer, request, frame_limit, session_envelope);
    let commit = RemoteServiceTerminalCommit::ExecutionRejection {
        peer: peer.clone(),
        key: request.idempotency_key,
        canonical_task_id: request.remote_task_id,
        diagnostic: "durable result is unresolved".to_owned(),
    }
    .with_reservation(Some(reservation));
    assert!(commit.complete(state, now));
}

struct Fixture {
    state: Arc<RemoteServiceIdempotency>,
    operator: RemoteComputationServiceHandle,
    clock: Arc<VirtualClock>,
    cx: Cx,
    peer: NodeId,
    request: SpawnRequest,
}

impl Fixture {
    fn new(session_envelope: bool, frame_limit: usize) -> Self {
        let state = Arc::new(RemoteServiceIdempotency::new(Duration::from_secs(10), 8));
        let operator = operator(&state);
        let clock = Arc::new(VirtualClock::new());
        clock.advance_to(Time::from_secs(100));
        let cx = context(Some(TimerDriverHandle::with_virtual_clock(Arc::clone(&clock))));
        let peer = NodeId::new("recovery-peer");
        let request = request();
        reject(
            &state,
            &cx,
            &peer,
            &request,
            Time::from_secs(100),
            frame_limit,
            session_envelope,
        );
        Self {
            state,
            operator,
            clock,
            cx,
            peer,
            request,
        }
    }

    fn ticket(&self) -> RemoteServiceRejectionRecovery {
        self.operator
            .prepare_rejection_recovery(&self.peer, &self.request)
            .expect("the exact unexpired rejection is recoverable")
    }

    fn assert_rejected(&self) {
        assert!(matches!(
            self.state.admit(&self.peer, &self.request, self.cx.now()),
            RemoteServiceIdempotencyAdmission::CachedExecutionRejection(message)
                if message == "durable result is unresolved"
        ));
    }
}

#[test]
fn established_recovery_preserves_identity_canonical_task_and_original_retention() {
    for session in [false, true] {
        let fixture = Fixture::new(session, 4096);
        let mut retry = fixture.request.clone();
        retry.remote_task_id = RemoteTaskId::from_raw(u64::MAX);
        retry.origin_node = NodeId::new("untrusted-origin-metadata");
        retry.lease = Duration::from_secs(2);
        let ticket = fixture
            .operator
            .prepare_rejection_recovery(&fixture.peer, &retry)
            .unwrap();
        assert_eq!(ticket.invocation().peer_node(), &fixture.peer);
        assert_eq!(ticket.invocation().request().origin_node, fixture.peer);
        assert_eq!(
            ticket.invocation().request().remote_task_id,
            fixture.request.remote_task_id
        );
        assert_eq!(ticket.invocation().request().input, fixture.request.input);
        assert_eq!(ticket.invocation().request().lease, retry.lease);
        assert!(ticket.complete(RemoteOutcome::Success(vec![99])).unwrap());
        assert!(matches!(
            fixture.state.admit(&fixture.peer, &retry, Time::from_secs(109)),
            RemoteServiceIdempotencyAdmission::CachedOutcome(RemoteOutcome::Success(bytes))
                if bytes == vec![99]
        ));
        {
            let inner = fixture.state.inner.lock();
            let peer = &inner.peers[&fixture.peer];
            let record = &peer.store.entries[&fixture.request.idempotency_key];
            assert_eq!(record.remote_task_id, fixture.request.remote_task_id);
            assert_eq!(record.expires_at, Some(Time::from_secs(110)));
            assert_eq!(peer.store.len(), 1);
            assert!(peer.reservations.is_empty());
            assert!(peer.execution_rejections.is_empty());
            assert_eq!(inner.expiries.len(), 1);
            assert_eq!(inner.next_expiry(), Some(Time::from_secs(110)));
        }
        let mut conflict = retry.clone();
        conflict.input = RemoteInput::new(vec![4]);
        assert!(matches!(
            fixture.state.admit(&fixture.peer, &conflict, Time::from_secs(109)),
            RemoteServiceIdempotencyAdmission::Conflict
        ));
        assert!(matches!(
            fixture.state.admit(&fixture.peer, &retry, Time::from_secs(110)),
            RemoteServiceIdempotencyAdmission::Execute
        ));
    }
}

#[test]
fn only_exact_rejected_records_can_create_tickets() {
    let fixture = Fixture::new(true, 4096);
    for change in 0..3 {
        let mut other = fixture.request.clone();
        match change {
            0 => other.idempotency_key = IdempotencyKey::from_raw(20),
            1 => other.computation = ComputationName::new("other"),
            _ => other.input = RemoteInput::new(vec![1, 2, 4]),
        }
        assert!(fixture
            .operator
            .prepare_rejection_recovery(&fixture.peer, &other)
            .is_none());
    }
    assert!(fixture
        .operator
        .prepare_rejection_recovery(&NodeId::new("other-peer"), &fixture.request)
        .is_none());
    fixture.assert_rejected();

    let mut active = fixture.request.clone();
    active.idempotency_key = IdempotencyKey::from_raw(21);
    assert!(matches!(
        fixture.state.admit(&fixture.peer, &active, Time::from_secs(100)),
        RemoteServiceIdempotencyAdmission::Execute
    ));
    assert!(fixture
        .operator
        .prepare_rejection_recovery(&fixture.peer, &active)
        .is_none());
    assert!(fixture.state.complete_outcome(
        &fixture.peer,
        active.idempotency_key,
        active.remote_task_id,
        RemoteOutcome::Failed("established application failure".to_owned()),
        Time::from_secs(100),
    ));
    assert!(fixture
        .operator
        .prepare_rejection_recovery(&fixture.peer, &active)
        .is_none());

    drop(fixture.ticket());
    fixture.assert_rejected();
}

#[test]
fn competing_tickets_and_same_key_task_reuse_never_overwrite_a_later_generation() {
    let fixture = Fixture::new(false, 4096);
    let first = fixture.ticket();
    let competing = fixture.ticket();
    let delayed = fixture.ticket();
    assert!(first.complete(RemoteOutcome::Success(vec![1])).unwrap());
    assert!(!competing.complete(RemoteOutcome::Success(vec![2])).unwrap());
    fixture.clock.advance_to(Time::from_secs(110));
    // Reuse every wire identity field, including the canonical task ID.
    reject(
        &fixture.state,
        &fixture.cx,
        &fixture.peer,
        &fixture.request,
        Time::from_secs(110),
        4096,
        false,
    );
    assert!(!delayed.complete(RemoteOutcome::Success(vec![3])).unwrap());
    fixture.assert_rejected();
    assert!(fixture.ticket().complete(RemoteOutcome::Success(vec![4])).unwrap());
    assert!(matches!(
        fixture.state.admit(&fixture.peer, &fixture.request, Time::from_secs(111)),
        RemoteServiceIdempotencyAdmission::CachedOutcome(RemoteOutcome::Success(bytes))
            if bytes == vec![4]
    ));
}

#[test]
fn recovery_tickets_and_operator_handles_do_not_keep_the_service_cache_alive() {
    let fixture = Fixture::new(false, 4096);
    let ticket = fixture.ticket();
    let weak = Arc::downgrade(&fixture.state);
    drop(fixture.state);
    assert!(weak.upgrade().is_none());
    assert!(fixture
        .operator
        .prepare_rejection_recovery(&fixture.peer, &fixture.request)
        .is_none());
    assert!(!ticket.complete(RemoteOutcome::Success(vec![1])).unwrap());
}

#[test]
fn recovery_uses_original_clock_and_refuses_expired_tickets() {
    let fixture = Fixture::new(true, 4096);
    let ambient_clock = Arc::new(VirtualClock::new());
    ambient_clock.advance_to(Time::MAX);
    let ambient = context(Some(TimerDriverHandle::with_virtual_clock(ambient_clock)));
    let _current = Cx::set_current(Some(ambient));
    let ticket = fixture.ticket();
    fixture.clock.advance_to(Time::from_secs(110));
    assert!(!ticket.complete(RemoteOutcome::Success(vec![1])).unwrap());
    assert!(fixture
        .operator
        .prepare_rejection_recovery(&fixture.peer, &fixture.request)
        .is_none());

    let state = Arc::new(RemoteServiceIdempotency::new(Duration::from_secs(3600), 1));
    let driverless = context(None);
    let peer = NodeId::new("recovery-peer");
    let request = request();
    let now = crate::time::raw_wall_now();
    reject(&state, &driverless, &peer, &request, now, 4096, false);
    let operator = operator(&state);
    let ticket = operator.prepare_rejection_recovery(&peer, &request).unwrap();
    assert!(ticket.complete(RemoteOutcome::Success(vec![2])).unwrap());
}

#[test]
fn oversized_or_undecodable_outcomes_preserve_the_rejection() {
    for session in [false, true] {
        let fixture = Fixture::new(session, 64 * 1024);
        assert!(matches!(
            fixture.ticket().complete(RemoteOutcome::Success(vec![255; 64 * 1024])),
            Err(RemoteComputationServiceError::FrameTooLarge { .. })
        ));
        fixture.assert_rejected();
        let mut reason = CancelReason::new(CancelKind::User);
        for _ in 0..70 {
            let mut next = CancelReason::new(CancelKind::User);
            next.cause = Some(Box::new(reason));
            reason = next;
        }
        assert!(matches!(
            fixture.ticket().complete(RemoteOutcome::Cancelled(reason)),
            Err(RemoteComputationServiceError::Serialization(_))
        ));
        fixture.assert_rejected();

        // A result fitting the original short task ID is still too large if a
        // retry uses the widest ID; publication must refuse before mutation.
        let response = RemoteServiceWireResponse::Outcome {
            remote_task_id: 7,
            outcome: RemoteOutcome::Success(vec![1; 256]).into(),
        };
        let short_size = if session {
            encode_remote_service_frame(
                &RemoteServiceSessionEvent::Terminal { response },
                4096,
            )
            .unwrap()
            .len()
        } else {
            encode_remote_service_frame(&response, 4096).unwrap().len()
        };
        let bounded = Fixture::new(session, short_size);
        assert!(matches!(
            bounded.ticket().complete(RemoteOutcome::Success(vec![1; 256])),
            Err(RemoteComputationServiceError::FrameTooLarge { .. })
        ));
        bounded.assert_rejected();
    }
}

#[derive(Debug)]
struct ExpiringClock {
    armed: AtomicBool,
    samples: AtomicUsize,
}

impl TimeSource for ExpiringClock {
    fn now(&self) -> Time {
        if self.armed.load(Ordering::SeqCst)
            && self.samples.fetch_add(1, Ordering::SeqCst) > 0
        {
            Time::from_secs(110)
        } else {
            Time::from_secs(100)
        }
    }
}

#[test]
fn expiry_is_rechecked_after_wire_validation() {
    let state = Arc::new(RemoteServiceIdempotency::new(Duration::from_secs(10), 1));
    let clock = Arc::new(ExpiringClock {
        armed: AtomicBool::new(false),
        samples: AtomicUsize::new(0),
    });
    let timer = TimerDriverHandle::new(Arc::new(TimerDriver::with_clock(Arc::clone(&clock))));
    let cx = context(Some(timer));
    let peer = NodeId::new("recovery-peer");
    let request = request();
    reject(&state, &cx, &peer, &request, Time::from_secs(100), 4096, true);
    let ticket = operator(&state).prepare_rejection_recovery(&peer, &request).unwrap();
    clock.armed.store(true, Ordering::SeqCst);
    assert!(!ticket.complete(RemoteOutcome::Success(vec![1])).unwrap());
    assert_eq!(clock.samples.load(Ordering::SeqCst), 2);
    assert!(state.inner.lock().peers[&peer]
        .execution_rejections
        .contains_key(&request.idempotency_key));
}

#[derive(Debug)]
struct ReenteringClock {
    state: Weak<RemoteServiceIdempotency>,
    dropped: Arc<AtomicBool>,
}

impl TimeSource for ReenteringClock {
    fn now(&self) -> Time {
        Time::from_secs(100)
    }
}

impl Drop for ReenteringClock {
    fn drop(&mut self) {
        let state = self.state.upgrade().expect("cache owner is alive");
        assert!(
            state.inner.try_lock().is_some(),
            "last clock ownership must retire after releasing the cache lock"
        );
        self.dropped.store(true, Ordering::SeqCst);
    }
}

#[test]
fn expired_and_replaced_rejection_clocks_retire_outside_the_cache_lock() {
    for replace in [false, true] {
        let state = Arc::new(RemoteServiceIdempotency::new(Duration::from_secs(10), 1));
        let dropped = Arc::new(AtomicBool::new(false));
        let clock = Arc::new(ReenteringClock {
            state: Arc::downgrade(&state),
            dropped: Arc::clone(&dropped),
        });
        let timer = TimerDriverHandle::new(Arc::new(TimerDriver::with_clock(clock)));
        let cx = context(Some(timer));
        let peer = NodeId::new("recovery-peer");
        let request = request();
        reject(&state, &cx, &peer, &request, Time::from_secs(100), 4096, true);
        drop(cx);
        assert!(!dropped.load(Ordering::SeqCst));
        if replace {
            assert!(state.complete_execution_rejection(
                &peer,
                request.idempotency_key,
                request.remote_task_id,
                "replacement without a recovery boundary".to_owned(),
                Time::from_secs(101),
            ));
        } else {
            assert!(matches!(
                state.admit(&peer, &request, Time::from_secs(110)),
                RemoteServiceIdempotencyAdmission::Execute
            ));
        }
        assert!(dropped.load(Ordering::SeqCst));
    }
}
