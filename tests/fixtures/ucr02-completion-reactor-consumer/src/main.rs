#![forbid(unsafe_code)]

use asupersync::runtime::reactor::{
    CompletionBuffer, CompletionCancelOutcome, CompletionOp, CompletionOutcome, CompletionReactor,
    CompletionSubmitErrorKind, HostCompletionReactor, Interest,
};
use asupersync::runtime::{
    CallerDrivenHostServices, RuntimeBuilder, RuntimeHostServices, RuntimePumpOutcome,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn main() {
    let failing_control = std::env::args().any(|arg| arg == "--failing-control");

    let services: Arc<dyn RuntimeHostServices> = Arc::new(CallerDrivenHostServices::new());
    let runtime = RuntimeBuilder::current_thread()
        .host_services(services)
        .build()
        .expect("build caller-driven runtime");

    let reactor = HostCompletionReactor::new(2).expect("create bounded completion reactor");
    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_clone = Arc::clone(&wakes);
    reactor.attach_pump_waker(Arc::new(move || {
        wakes_clone.fetch_add(1, Ordering::SeqCst);
    }));

    // 1. Reverse-order completion + bounded queue overflow returning caller buffer
    let b1 = CompletionBuffer::new(16);
    let b1_id = b1.id();
    let b2 = CompletionBuffer::new(16);
    let b2_id = b2.id();
    let b_overflow = CompletionBuffer::new(8);
    let b_overflow_id = b_overflow.id();

    let op1 = reactor
        .submit(CompletionOp::FileReadAt {
            fd: 10,
            offset: 0,
            buffer: b1,
        })
        .expect("submit op1");
    let op2 = reactor
        .submit(CompletionOp::FileReadAt {
            fd: 11,
            offset: 16,
            buffer: b2,
        })
        .expect("submit op2");

    let full_err = reactor
        .submit(CompletionOp::FileWriteAt {
            fd: 12,
            offset: 0,
            buffer: b_overflow,
        })
        .expect_err("queue must reject 3rd submission at capacity 2");
    assert_eq!(
        full_err.kind,
        CompletionSubmitErrorKind::QueueFull { capacity: 2 }
    );
    assert_eq!(
        full_err.buffer.expect("overflow buffer returned").id(),
        b_overflow_id
    );

    // Complete op2 before op1 (reverse order) and cancel op1 before completion
    assert!(reactor.complete_host_op(
        op2,
        CompletionOutcome::Completed {
            bytes_transferred: 7,
        },
        Some(b"reverse"),
    ));
    assert_eq!(
        reactor.cancel(op2),
        CompletionCancelOutcome::AlreadyCompleted
    );
    assert_eq!(
        reactor.cancel(op1),
        CompletionCancelOutcome::CancelRequested
    );

    let step = runtime.pump_step().expect("caller pump step");
    assert_eq!(step.outcome(), RuntimePumpOutcome::Idle);

    let mut events = Vec::new();
    assert_eq!(
        reactor.reap(&mut events, 4, Some(Duration::ZERO)).unwrap(),
        2
    );
    assert_eq!(events[0].id, op2);
    assert_eq!(events[0].buffer.as_ref().unwrap().id(), b2_id);
    assert_eq!(events[0].buffer.as_ref().unwrap().as_slice(), b"reverse");
    assert_eq!(events[1].id, op1);
    assert!(events[1].is_cancelled());
    assert_eq!(events[1].buffer.as_ref().unwrap().id(), b1_id);

    // 2. Reuse slot and verify stale completion does NOT wake new owner
    let reused = reactor
        .submit(CompletionOp::EventWait {
            fd: 42,
            interest: Interest::READABLE,
        })
        .expect("reuse freed slot");
    assert_ne!(reused.generation(), op1.generation());
    let wakes_before = wakes.load(Ordering::SeqCst);
    let late_delivered = reactor.complete_host_op(
        op1,
        CompletionOutcome::Completed {
            bytes_transferred: 1,
        },
        Some(b"stale"),
    );
    if failing_control {
        assert!(
            late_delivered,
            "failing-control intentionally expects stale completion to wake new owner (must fail)"
        );
    }
    assert!(!late_delivered, "stale completion must be suppressed");
    assert_eq!(wakes.load(Ordering::SeqCst), wakes_before);

    let report = reactor.shutdown().expect("shutdown");
    assert_eq!(report.outstanding_operations, 0);
    assert_eq!(report.outstanding_buffers, 0);
    assert_eq!(report.drained_events.len(), 1);
    assert_eq!(report.drained_events[0].id, reused);
    assert!(report.drained_events[0].is_cancelled());
    println!("UCR02_STANDALONE_CONSUMER_PASS");
}
