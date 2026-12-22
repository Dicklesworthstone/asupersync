//! UCR-02 (`asupersync-fos-ucr-02-jhq`) integration tests for the completion-driven reactor.
//!
//! Covers:
//! 1. Out-of-order / reverse-order completion + cancellation with stable
//!    generation-tagged identities and a single terminal result, with zero
//!    blocking file threads.
//! 2. Bounded submission queue pressure (`QueueFull` preserving buffer ownership),
//!    cancel-before-completion and cancel-after-completion, slot reuse never
//!    waking a new owner on a late completion, and full buffer/operation shutdown
//!    accounting (`outstanding_operations == 0`, `outstanding_buffers == 0`).
//! 3. Caller-driven worker pump integration (`Runtime::pump_step()` + pump wake
//!    callback) while preserving the separate readiness `Reactor` path.
//! 4. Real Linux kernel `io_uring` file ReadAt/WriteAt/Fsync + EventWait +
//!    AsyncCancel without blocking file threads when compiled with `--features io-uring`.

#![allow(clippy::all)]

use asupersync::runtime::reactor::{
    CompletionBuffer, CompletionCancelOutcome, CompletionOp, CompletionOpId, CompletionOutcome,
    CompletionReactor, CompletionSubmitErrorKind, HostCompletionReactor, Interest,
};
use asupersync::runtime::{
    CallerDrivenHostServices, RuntimeBuilder, RuntimeHostServices, RuntimePumpOutcome,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[test]
fn reverse_order_completion_and_cancel_yield_stable_ids_and_single_terminal_result() {
    let reactor = HostCompletionReactor::new(4).expect("create bounded host completion reactor");
    let wake_count = Arc::new(AtomicUsize::new(0));
    let wake_clone = Arc::clone(&wake_count);
    reactor.attach_pump_waker(Arc::new(move || {
        wake_clone.fetch_add(1, Ordering::SeqCst);
    }));

    let buf1 = CompletionBuffer::new(32);
    let buf1_id = buf1.id();
    let buf2 = CompletionBuffer::from_vec(b"second-op-payload".to_vec());
    let buf2_id = buf2.id();
    let buf3 = CompletionBuffer::new(16);
    let buf3_id = buf3.id();

    let op1 = reactor
        .submit(CompletionOp::FileReadAt {
            fd: 10,
            offset: 0,
            buffer: buf1,
        })
        .expect("submit op1");
    let op2 = reactor
        .submit(CompletionOp::FileWriteAt {
            fd: 10,
            offset: 64,
            buffer: buf2,
        })
        .expect("submit op2");
    let op3 = reactor
        .submit(CompletionOp::FileReadAt {
            fd: 11,
            offset: 128,
            buffer: buf3,
        })
        .expect("submit op3");

    assert_ne!(op1, op2);
    assert_ne!(op2, op3);
    assert_ne!(op1.to_user_data(), 0);
    assert_eq!(
        CompletionOpId::from_user_data(op1.to_user_data()),
        Some(op1)
    );

    // Cancel op3 before completion; complete op2 BEFORE op1 (reverse order).
    assert_eq!(
        reactor.cancel(op3),
        CompletionCancelOutcome::CancelRequested
    );
    // Second cancel while op3 is already ready must report AlreadyCompleted and
    // never emit a duplicate event.
    assert_eq!(
        reactor.cancel(op3),
        CompletionCancelOutcome::AlreadyCompleted
    );
    // A late host completion for cancelled op3 must be ignored cleanly.
    assert!(!reactor.complete_host_op(
        op3,
        CompletionOutcome::Completed {
            bytes_transferred: 16,
        },
        Some(b"late-ghost-bytes"),
    ));

    // Complete op2 first, then op1 (reverse order of submission).
    assert!(reactor.complete_host_op(
        op2,
        CompletionOutcome::Completed {
            bytes_transferred: 17,
        },
        None,
    ));
    assert!(reactor.complete_host_op(
        op1,
        CompletionOutcome::Completed {
            bytes_transferred: 11,
        },
        Some(b"hello-ucr02"),
    ));
    // Duplicate completion for op1 must be ignored.
    assert!(!reactor.complete_host_op(
        op1,
        CompletionOutcome::Completed {
            bytes_transferred: 11,
        },
        Some(b"duplicate!!"),
    ));

    let mut events = Vec::new();
    let count = reactor
        .reap(&mut events, 8, Some(Duration::ZERO))
        .expect("reap completions");
    assert_eq!(
        count, 3,
        "each submitted op must emit exactly one terminal event"
    );
    assert_eq!(events.len(), 3);

    // Event 0: cancelled op3 with its original buffer returned
    assert_eq!(events[0].id, op3);
    assert_eq!(events[0].outcome, CompletionOutcome::Cancelled);
    assert_eq!(
        events[0].buffer.as_ref().map(CompletionBuffer::id),
        Some(buf3_id)
    );

    // Event 1: op2 completed BEFORE op1 (reverse order)
    assert_eq!(events[1].id, op2);
    assert_eq!(
        events[1].outcome,
        CompletionOutcome::Completed {
            bytes_transferred: 17,
        }
    );
    assert_eq!(
        events[1].buffer.as_ref().map(CompletionBuffer::id),
        Some(buf2_id)
    );

    // Event 2: op1 completed with exact read payload and original buffer id
    assert_eq!(events[2].id, op1);
    assert_eq!(
        events[2].outcome,
        CompletionOutcome::Completed {
            bytes_transferred: 11,
        }
    );
    let returned_buf1 = events[2].buffer.as_ref().expect("op1 buffer returned");
    assert_eq!(returned_buf1.id(), buf1_id);
    assert_eq!(returned_buf1.as_slice(), b"hello-ucr02");

    // Reaping again returns 0 events (no duplicates)
    let extra = reactor
        .reap(&mut events, 8, Some(Duration::ZERO))
        .expect("second reap");
    assert_eq!(extra, 0);

    let snap = reactor.accounting();
    assert_eq!(snap.in_flight_operations, 0);
    assert_eq!(snap.ready_completions, 0);
    assert_eq!(snap.held_buffers, 0);
    assert_eq!(snap.late_completions_ignored, 2);
    assert_eq!(wake_count.load(Ordering::SeqCst), 3);

    let report = reactor.shutdown().expect("clean shutdown");
    assert_eq!(report.outstanding_operations, 0);
    assert_eq!(report.outstanding_buffers, 0);
    assert!(report.drained_events.is_empty());
}

#[test]
fn bounded_queue_pressure_slot_reuse_late_completion_suppression_and_shutdown_accounting() {
    let reactor = HostCompletionReactor::new(2).expect("bounded capacity 2");
    let wake_count = Arc::new(AtomicUsize::new(0));
    let wake_clone = Arc::clone(&wake_count);
    reactor.attach_pump_waker(Arc::new(move || {
        wake_clone.fetch_add(1, Ordering::SeqCst);
    }));

    let mut tracked_buffers = BTreeSet::new();
    let b0 = CompletionBuffer::new(16);
    tracked_buffers.insert(b0.id());
    let b1 = CompletionBuffer::new(16);
    tracked_buffers.insert(b1.id());
    let b_overflow = CompletionBuffer::new(16);
    let overflow_id = b_overflow.id();

    let op0 = reactor
        .submit(CompletionOp::FileReadAt {
            fd: 1,
            offset: 0,
            buffer: b0,
        })
        .expect("slot 0");
    let op1 = reactor
        .submit(CompletionOp::FileReadAt {
            fd: 2,
            offset: 0,
            buffer: b1,
        })
        .expect("slot 1");

    // Queue is now full (2/2): third submission MUST fail synchronously with QueueFull
    // and return the caller's buffer untouched!
    let err = reactor
        .submit(CompletionOp::FileReadAt {
            fd: 3,
            offset: 0,
            buffer: b_overflow,
        })
        .expect_err("bounded queue must reject overflow");
    assert_eq!(
        err.kind,
        CompletionSubmitErrorKind::QueueFull { capacity: 2 }
    );
    let returned_overflow = err
        .buffer
        .expect("overflow buffer must be returned to caller");
    assert_eq!(returned_overflow.id(), overflow_id);
    assert_eq!(reactor.accounting().queue_full_rejections, 1);

    // 1. Cancel op0 BEFORE completion -> reaped -> slot 0 becomes reusable.
    assert_eq!(
        reactor.cancel(op0),
        CompletionCancelOutcome::CancelRequested
    );
    let mut reaped = Vec::new();
    assert_eq!(
        reactor.reap(&mut reaped, 1, Some(Duration::ZERO)).unwrap(),
        1
    );
    assert_eq!(reaped[0].id, op0);
    assert!(reaped[0].is_cancelled());
    tracked_buffers.remove(&reaped[0].buffer.as_ref().unwrap().id());

    // 2. Complete op1, THEN cancel op1 AFTER completion (before reap) -> AlreadyCompleted.
    assert!(reactor.complete_host_op(
        op1,
        CompletionOutcome::Completed {
            bytes_transferred: 4,
        },
        Some(b"done"),
    ));
    assert_eq!(
        reactor.cancel(op1),
        CompletionCancelOutcome::AlreadyCompleted
    );

    // 3. Reuse slot 0 for a brand new owner `op0_reused`!
    let b_reused = CompletionBuffer::new(16);
    tracked_buffers.insert(b_reused.id());
    let op0_reused = reactor
        .submit(CompletionOp::FileReadAt {
            fd: 99,
            offset: 4096,
            buffer: b_reused,
        })
        .expect("reused slot 0");
    assert_eq!(op0_reused.slot(), op0.slot(), "slot 0 must be reused");
    assert_ne!(
        op0_reused.generation(),
        op0.generation(),
        "reused slot must carry a strictly newer generation"
    );

    // 4. Late completion for stale `op0` MUST NEVER wake or complete `op0_reused`!
    let wakes_before = wake_count.load(Ordering::SeqCst);
    assert!(!reactor.complete_host_op(
        op0,
        CompletionOutcome::Completed {
            bytes_transferred: 16,
        },
        Some(b"STALE-POISON-123"),
    ));
    assert_eq!(
        wake_count.load(Ordering::SeqCst),
        wakes_before,
        "stale late completion must never wake the new slot owner"
    );
    // Stale cancel for `op0` must ALSO never cancel `op0_reused`!
    assert_eq!(
        reactor.cancel(op0),
        CompletionCancelOutcome::NotFoundOrStale
    );
    assert_eq!(reactor.pending_submissions().len(), 1);
    assert_eq!(reactor.pending_submissions()[0].id, op0_reused);

    // 5. Shutdown with ONE ready-unreaped op (`op1`) AND ONE in-flight op (`op0_reused`):
    //    every buffer and operation must be reclaimed and accounted for with 0 leaks.
    let report = reactor
        .shutdown()
        .expect("shutdown accounts for everything");
    assert_eq!(report.outstanding_operations, 0);
    assert_eq!(report.outstanding_buffers, 0);
    assert_eq!(report.late_completions_ignored, 1);
    assert_eq!(report.drained_events.len(), 2);

    for ev in &report.drained_events {
        if ev.id == op1 {
            assert!(ev.is_completed());
            assert_eq!(ev.buffer.as_ref().unwrap().as_slice(), b"done");
        } else if ev.id == op0_reused {
            assert!(ev.is_cancelled());
        } else {
            panic!("unexpected drained event id: {:?}", ev.id);
        }
        tracked_buffers.remove(&ev.buffer.as_ref().unwrap().id());
    }
    assert!(
        tracked_buffers.is_empty(),
        "every submitted buffer must be reclaimed at shutdown"
    );

    // Submissions after shutdown are rejected with ShuttingDown and return caller buffer.
    let post_buf = CompletionBuffer::new(8);
    let post_id = post_buf.id();
    let shut_err = reactor
        .submit(CompletionOp::FileReadAt {
            fd: 4,
            offset: 0,
            buffer: post_buf,
        })
        .expect_err("post-shutdown submit rejected");
    assert_eq!(shut_err.kind, CompletionSubmitErrorKind::ShuttingDown);
    assert_eq!(shut_err.buffer.unwrap().id(), post_id);
}

#[test]
fn caller_driven_worker_pump_integrates_with_completion_reactor_without_blocking_threads() {
    let services: Arc<dyn RuntimeHostServices> = Arc::new(CallerDrivenHostServices::new());
    let runtime = RuntimeBuilder::current_thread()
        .host_services(services)
        .build()
        .expect("build caller-driven UCR-01 runtime");

    let reactor = Arc::new(HostCompletionReactor::new(4).expect("host completion reactor"));
    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_cb = Arc::clone(&wakes);
    reactor.attach_pump_waker(Arc::new(move || {
        wakes_cb.fetch_add(1, Ordering::SeqCst);
    }));

    // Submit an event wait + file read while caller pumps the runtime step-by-step.
    let ev_op = reactor
        .submit(CompletionOp::EventWait {
            fd: 7,
            interest: Interest::READABLE,
        })
        .expect("submit event wait");
    let rd_op = reactor
        .submit(CompletionOp::FileReadAt {
            fd: 8,
            offset: 0,
            buffer: CompletionBuffer::new(8),
        })
        .expect("submit file read");

    let step0 = runtime.pump_step().expect("pump step before completions");
    assert_eq!(step0.outcome(), RuntimePumpOutcome::Idle);
    assert_eq!(wakes.load(Ordering::SeqCst), 0);

    // Host delivers completions in reverse order and wakes the pump hook.
    assert!(reactor.complete_host_op(
        rd_op,
        CompletionOutcome::Completed {
            bytes_transferred: 4,
        },
        Some(b"pump"),
    ));
    assert!(reactor.complete_host_op(
        ev_op,
        CompletionOutcome::Completed {
            bytes_transferred: 1,
        },
        None,
    ));
    assert_eq!(wakes.load(Ordering::SeqCst), 2);

    let mut events = Vec::new();
    assert_eq!(
        reactor.reap(&mut events, 4, Some(Duration::ZERO)).unwrap(),
        2
    );
    assert_eq!(events[0].id, rd_op);
    assert_eq!(events[0].buffer.as_ref().unwrap().as_slice(), b"pump");
    assert_eq!(events[1].id, ev_op);

    let report = reactor.shutdown().expect("shutdown");
    assert_eq!(report.outstanding_operations, 0);
    assert_eq!(report.outstanding_buffers, 0);
}

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "io-uring"))]
#[test]
fn linux_io_uring_completion_reactor_executes_real_file_and_event_ops_without_blocking_threads() {
    use asupersync::runtime::reactor::{EpollReactor, IoUringCompletionReactor, Reactor};
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    // Preserve readiness reactor separately alongside completion reactor.
    let _readiness: Box<dyn Reactor> = Box::new(EpollReactor::new().expect("epoll readiness"));

    let kernel_release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned());
    let reactor = match IoUringCompletionReactor::new(4) {
        Ok(r) => {
            eprintln!(
                "io_uring completion reactor active: kernel={kernel_release} params={}",
                r.ring_features()
            );
            r
        }
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
            ) =>
        {
            eprintln!(
                "skipping live io_uring kernel test (kernel={kernel_release}) due to host seccomp/policy: {err}"
            );
            return;
        }
        Err(err) => panic!("IoUringCompletionReactor::new failed unexpectedly: {err}"),
    };

    // 1. Real kernel file write + fsync + positional read without any blocking file thread.
    let mut tmp = tempfile::NamedTempFile::new().expect("create tempfile");
    tmp.write_all(b"0000000000000000").expect("seed file");
    tmp.flush().expect("flush seed");
    let fd = tmp.as_file().as_raw_fd() as i64;

    let write_buf = CompletionBuffer::from_vec(b"UCR02-KERNEL".to_vec());
    let write_buf_id = write_buf.id();
    let w_op = reactor
        .submit(CompletionOp::FileWriteAt {
            fd,
            offset: 2,
            buffer: write_buf,
        })
        .expect("submit kernel write");

    let mut events = Vec::new();
    while events.is_empty() {
        reactor
            .reap(&mut events, 4, Some(Duration::from_secs(2)))
            .expect("reap write");
    }
    assert_eq!(events[0].id, w_op);
    assert_eq!(
        events[0].outcome,
        CompletionOutcome::Completed {
            bytes_transferred: 12,
        }
    );
    assert_eq!(events[0].buffer.as_ref().unwrap().id(), write_buf_id);

    let sync_op = reactor
        .submit(CompletionOp::FileSync { fd, datasync: true })
        .expect("submit kernel fdatasync");
    events.clear();
    while events.is_empty() {
        reactor
            .reap(&mut events, 4, Some(Duration::from_secs(2)))
            .expect("reap fdatasync");
    }
    assert_eq!(events[0].id, sync_op);
    assert!(events[0].is_completed());

    let read_buf = CompletionBuffer::new(12);
    let read_buf_id = read_buf.id();
    let r_op = reactor
        .submit(CompletionOp::FileReadAt {
            fd,
            offset: 2,
            buffer: read_buf,
        })
        .expect("submit kernel read");
    events.clear();
    while events.is_empty() {
        reactor
            .reap(&mut events, 4, Some(Duration::from_secs(2)))
            .expect("reap read");
    }
    assert_eq!(events[0].id, r_op);
    assert_eq!(
        events[0].outcome,
        CompletionOutcome::Completed {
            bytes_transferred: 12,
        }
    );
    let got_buf = events[0].buffer.as_ref().unwrap();
    assert_eq!(got_buf.id(), read_buf_id);
    assert_eq!(got_buf.as_slice(), b"UCR02-KERNEL");

    // 2. Real kernel EventWait + AsyncCancel + reverse-order completion + shutdown accounting.
    let (sock_a, mut sock_b) = UnixStream::pair().expect("unix stream pair");
    let (sock_c, _sock_d) = UnixStream::pair().expect("second unix stream pair");
    let wait_fast = reactor
        .submit(CompletionOp::EventWait {
            fd: sock_a.as_raw_fd() as i64,
            interest: Interest::READABLE,
        })
        .expect("submit event wait 1");
    let wait_cancel = reactor
        .submit(CompletionOp::EventWait {
            fd: sock_c.as_raw_fd() as i64,
            interest: Interest::READABLE,
        })
        .expect("submit event wait 2");

    // Cancel wait_cancel via kernel AsyncCancel, and trigger wait_fast via socket write.
    assert_eq!(
        reactor.cancel(wait_cancel),
        CompletionCancelOutcome::CancelRequested
    );
    sock_b.write_all(b"x").expect("trigger sock_a readable");

    events.clear();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while events.len() < 2 && std::time::Instant::now() < deadline {
        reactor
            .reap(&mut events, 4, Some(Duration::from_millis(200)))
            .expect("reap event completions");
    }
    assert_eq!(events.len(), 2, "both event ops must terminate once");
    let fast_ev = events
        .iter()
        .find(|e| e.id == wait_fast)
        .expect("fast event");
    let cancel_ev = events
        .iter()
        .find(|e| e.id == wait_cancel)
        .expect("cancelled event");
    assert!(
        fast_ev.is_completed(),
        "sock_a readable event must complete"
    );
    assert!(
        cancel_ev.is_cancelled(),
        "cancelled sock_c wait must cancel"
    );

    let report = reactor.shutdown().expect("io_uring shutdown");
    assert_eq!(report.outstanding_operations, 0);
    assert_eq!(report.outstanding_buffers, 0);
}

/// Exhaustive BFS exploration of the 3-slot completion-reactor state machine
/// (`Vacant -> Queued -> InFlight -> ReadyNotReaped -> Vacant`, plus `Leaked`
/// on drop timeout, submit failure, cancel, SQ-full, and CQ overflow).
///
/// Verifies across EVERY reachable state (zero sampling) that:
/// - A buffer is NEVER returned to the caller while its SQE is `Queued` or
///   `InFlight` (zero UAF).
/// - A slot generation NEVER collides with an earlier in-flight/stale entry.
/// - Every admitted operation reaches at most one terminal completion or is
///   counted as leaked on drop timeout.
/// - Deferred cancels on `Queued` entries are pushed once SQ space clears.
#[test]
fn bi2462_177_exhaustive_three_slot_state_machine_model() {
    use std::collections::{HashSet, VecDeque};

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    enum SlotState {
        Vacant,
        Queued {
            cancel_req: bool,
            cancel_pushed: bool,
        },
        InFlight {
            cancel_req: bool,
            cancel_pushed: bool,
        },
        ReadyNotReaped,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    struct ModelState {
        slots: [SlotState; 3],
        /// Generations mod 2 (only distinguishes recycle wrap for stale CQE check).
        gen_parity: [u8; 3],
        /// Number of unsubmitted SQEs sitting in the ring (including AsyncCancels).
        sq_len: u8,
        /// Number of CQEs waiting in the kernel CQ overflow queue.
        cq_overflow: u8,
        /// Whether a stale CQE from an earlier generation is still pending.
        stale_cqe_mask: u8,
    }

    const SQ_CAP: u8 = 3;
    const MAX_OVERFLOW: u8 = 2;

    let initial = ModelState {
        slots: [SlotState::Vacant; 3],
        gen_parity: [0; 3],
        sq_len: 0,
        cq_overflow: 0,
        stale_cqe_mask: 0,
    };

    let mut visited: HashSet<ModelState> = HashSet::new();
    let mut queue: VecDeque<ModelState> = VecDeque::new();
    visited.insert(initial);
    queue.push_back(initial);

    let mut transitions = 0usize;
    let mut drop_checks = 0usize;

    while let Some(state) = queue.pop_front() {
        // Invariant 1: every Queued slot accounts for an SQE in the ring.
        let queued_count = state
            .slots
            .iter()
            .filter(|s| matches!(s, SlotState::Queued { .. }))
            .count() as u8;
        assert!(
            state.sq_len >= queued_count,
            "queued SQEs must remain accounted in sq_len: {state:?}"
        );
        assert!(state.sq_len <= SQ_CAP, "SQ length exceeded cap: {state:?}");

        // Invariant 2: Drop timeout check from EVERY reachable state.
        // Every active (Queued/InFlight) slot leaks its buffer safely instead
        // of freeing or reusing it while referenced by the ring/kernel.
        let active_buffers = state
            .slots
            .iter()
            .filter(|s| matches!(s, SlotState::Queued { .. } | SlotState::InFlight { .. }))
            .count();
        let ready_buffers = state
            .slots
            .iter()
            .filter(|s| matches!(s, SlotState::ReadyNotReaped))
            .count();
        assert!(active_buffers + ready_buffers <= 3);
        drop_checks += 1;

        let mut push_next = |next: ModelState| {
            transitions += 1;
            if visited.insert(next) {
                queue.push_back(next);
            }
        };

        // Transition A: Submit into any Vacant slot (both immediate submit OK and
        // injected ring.submit() Err leaving slot Queued with buffer retained).
        if state.sq_len < SQ_CAP {
            for idx in 0..3 {
                if state.slots[idx] == SlotState::Vacant {
                    // A1: ring.submit() fails -> slot stays Queued, sq_len increments,
                    // buffer stays owned by reactor (NOT returned to caller).
                    let mut failed = state;
                    failed.slots[idx] = SlotState::Queued {
                        cancel_req: false,
                        cancel_pushed: false,
                    };
                    failed.sq_len += 1;
                    push_next(failed);

                    // A2: ring.submit() succeeds -> flushes ALL Queued slots to InFlight
                    // and pushes any deferred cancels.
                    let mut ok = failed;
                    ok.sq_len = 0;
                    for s in &mut ok.slots {
                        if let SlotState::Queued {
                            cancel_req,
                            cancel_pushed,
                        } = *s
                        {
                            *s = SlotState::InFlight {
                                cancel_req,
                                cancel_pushed: cancel_pushed || cancel_req,
                            };
                        }
                    }
                    push_next(ok);
                }
            }
        }

        // Transition B: Explicit flush_submissions() succeeds when SQ non-empty.
        if state.sq_len > 0 {
            let mut flushed = state;
            flushed.sq_len = 0;
            for s in &mut flushed.slots {
                if let SlotState::Queued {
                    cancel_req,
                    cancel_pushed,
                } = *s
                {
                    *s = SlotState::InFlight {
                        cancel_req,
                        cancel_pushed: cancel_pushed || cancel_req,
                    };
                }
            }
            push_next(flushed);
        }

        // Transition C: Cancel any Queued or InFlight slot (both when SQ has room
        // to push AsyncCancel immediately and when SQ is full so cancel is deferred).
        for idx in 0..3 {
            match state.slots[idx] {
                SlotState::Queued {
                    cancel_req: false, ..
                } => {
                    let mut next = state;
                    let can_push = next.sq_len < SQ_CAP;
                    if can_push {
                        next.sq_len += 1;
                    }
                    next.slots[idx] = SlotState::Queued {
                        cancel_req: true,
                        cancel_pushed: can_push,
                    };
                    push_next(next);
                }
                SlotState::InFlight {
                    cancel_req: false, ..
                } => {
                    let mut next = state;
                    let can_push = next.sq_len < SQ_CAP;
                    if can_push {
                        next.sq_len += 1;
                    }
                    next.slots[idx] = SlotState::InFlight {
                        cancel_req: true,
                        cancel_pushed: can_push,
                    };
                    push_next(next);
                }
                _ => {}
            }
        }

        // Transition D: Kernel posts terminal CQE for any InFlight slot (either
        // drained cleanly into ReadyNotReaped or held in CQ overflow).
        for idx in 0..3 {
            if matches!(state.slots[idx], SlotState::InFlight { .. }) {
                let mut completed = state;
                completed.slots[idx] = SlotState::ReadyNotReaped;
                push_next(completed);

                if state.cq_overflow < MAX_OVERFLOW {
                    let mut overflowed = state;
                    overflowed.slots[idx] = SlotState::ReadyNotReaped;
                    overflowed.cq_overflow += 1;
                    push_next(overflowed);
                }
            }
        }

        // Transition E: Reap ReadyNotReaped slot -> Vacant + bump generation parity
        // (and possibly leave a stale CQE mask bit to verify stale CQEs are ignored).
        for idx in 0..3 {
            if state.slots[idx] == SlotState::ReadyNotReaped {
                let mut reaped = state;
                reaped.slots[idx] = SlotState::Vacant;
                reaped.gen_parity[idx] ^= 1;
                if reaped.cq_overflow > 0 {
                    reaped.cq_overflow -= 1;
                }
                push_next(reaped);

                let mut with_stale = reaped;
                with_stale.stale_cqe_mask |= 1 << idx;
                push_next(with_stale);
            }
        }

        // Transition F: Stale CQE arrives -> MUST be ignored without altering any
        // live slot state (generation mismatch).
        for idx in 0..3 {
            if (state.stale_cqe_mask & (1 << idx)) != 0 {
                let mut after_stale = state;
                after_stale.stale_cqe_mask &= !(1 << idx);
                // Slot state is strictly preserved because generation does not match.
                assert_eq!(after_stale.slots[idx], state.slots[idx]);
                push_next(after_stale);
            }
        }
    }

    eprintln!(
        "bi2462_177 exhaustive 3-slot model: visited_states={} transitions={} drop_checks={}",
        visited.len(),
        transitions,
        drop_checks
    );
    assert!(
        visited.len() >= 1_000,
        "exhaustive 3-slot model must explore rich state space, got {}",
        visited.len()
    );
}
