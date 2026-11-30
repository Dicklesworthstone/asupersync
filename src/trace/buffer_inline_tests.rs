#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::expect_fun_call,
    clippy::map_unwrap_or,
    clippy::cast_possible_wrap,
    clippy::future_not_send
)]
use super::*;
use crate::trace::event::{TraceData, TraceEventKind};
use crate::types::Time;

fn make_event(seq: u64) -> TraceEvent {
    TraceEvent::new(
        seq,
        Time::ZERO,
        TraceEventKind::UserTrace,
        TraceData::Message(format!("event {seq}")),
    )
}

#[test]
fn push_and_iterate() {
    let mut buf = TraceBuffer::new(4);
    buf.push(make_event(1));
    buf.push(make_event(2));
    buf.push(make_event(3));

    let seqs: Vec<_> = buf.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![1, 2, 3]);
}

#[test]
fn overflow_wraps() {
    let mut buf = TraceBuffer::new(3);
    buf.push(make_event(1));
    buf.push(make_event(2));
    buf.push(make_event(3));
    buf.push(make_event(4)); // Overwrites 1
    buf.push(make_event(5)); // Overwrites 2

    let seqs: Vec<_> = buf.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![3, 4, 5]);
}

#[test]
fn trace_buffer_debug() {
    let buf = TraceBuffer::new(4);
    let dbg = format!("{buf:?}");
    assert!(dbg.contains("TraceBuffer"));
}

#[test]
fn trace_buffer_new_capacity() {
    let buf = TraceBuffer::new(16);
    assert_eq!(buf.capacity(), 16);
    assert_eq!(buf.len(), 0);
    assert!(buf.is_empty());
    assert!(!buf.is_full());
}

#[test]
fn trace_buffer_capacity_clamps_to_one() {
    let buf = TraceBuffer::new(0);
    assert_eq!(buf.capacity(), 1);
}

#[test]
fn trace_buffer_is_full() {
    let mut buf = TraceBuffer::new(2);
    assert!(!buf.is_full());
    buf.push(make_event(1));
    assert!(!buf.is_full());
    buf.push(make_event(2));
    assert!(buf.is_full());
}

#[test]
fn trace_buffer_clear() {
    let mut buf = TraceBuffer::new(4);
    buf.push(make_event(1));
    buf.push(make_event(2));
    assert_eq!(buf.len(), 2);
    buf.clear();
    assert_eq!(buf.len(), 0);
    assert!(buf.is_empty());
    assert!(buf.last().is_none());
}

#[test]
fn trace_buffer_last_empty() {
    let buf = TraceBuffer::new(4);
    assert!(buf.last().is_none());
}

#[test]
fn trace_buffer_regrows_and_wraps_after_clear() {
    // Exercises the lazy-growth re-use path: fill to capacity (physical
    // Vec fully grown + wrapped), clear (Vec::clear resets physical len
    // but keeps allocation), then push past capacity again so the ring
    // must re-grow from empty and wrap a second time.
    let mut buf = TraceBuffer::new(3);
    for seq in 1..=5 {
        buf.push(make_event(seq)); // ends holding 3,4,5
    }
    assert_eq!(buf.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![3, 4, 5]);
    assert!(buf.is_full());

    buf.clear();
    assert_eq!(buf.len(), 0);
    assert!(!buf.is_full());
    assert_eq!(buf.capacity(), 3);

    // Re-grow from empty and wrap again.
    for seq in 10..=14 {
        buf.push(make_event(seq)); // ends holding 12,13,14
    }
    assert_eq!(
        buf.iter().map(|e| e.seq).collect::<Vec<_>>(),
        vec![12, 13, 14]
    );
    assert_eq!(buf.last().unwrap().seq, 14);
    assert!(buf.is_full());
}

#[test]
fn trace_buffer_last_returns_newest() {
    let mut buf = TraceBuffer::new(4);
    buf.push(make_event(10));
    buf.push(make_event(20));
    buf.push(make_event(30));
    assert_eq!(buf.last().unwrap().seq, 30);
}

#[test]
fn trace_buffer_default() {
    let buf = TraceBuffer::default();
    assert_eq!(buf.capacity(), 1024);
    assert!(buf.is_empty());
}

#[test]
fn trace_buffer_iter_empty() {
    let buf = TraceBuffer::new(4);
    assert_eq!(buf.iter().count(), 0);
}

#[test]
fn trace_buffer_handle_debug() {
    let handle = TraceBufferHandle::new(8);
    let dbg = format!("{handle:?}");
    assert!(dbg.contains("TraceBufferHandle"));
}

#[test]
fn trace_buffer_handle_clone() {
    let handle = TraceBufferHandle::new(8);
    handle.push_event(make_event(1));
    let handle2 = handle.clone();
    // Cloned handle shares the same buffer
    assert_eq!(handle.len(), 1);
    assert_eq!(handle2.len(), 1);
}

#[test]
fn trace_buffer_handle_next_seq_increments() {
    let handle = TraceBufferHandle::new(4);
    assert_eq!(handle.next_seq(), 0);
    assert_eq!(handle.next_seq(), 1);
    assert_eq!(handle.next_seq(), 2);
}

#[test]
fn trace_buffer_handle_push_and_snapshot() {
    let handle = TraceBufferHandle::new(4);
    handle.push_event(make_event(10));
    handle.push_event(make_event(20));
    let snap = handle.snapshot();
    assert_eq!(snap.len(), 2);
    assert_eq!(snap[0].seq, 10);
    assert_eq!(snap[1].seq, 20);
}

#[test]
fn trace_buffer_handle_push_advances_sequence_allocator() {
    let handle = TraceBufferHandle::new(4);
    handle.push_event(make_event(10));
    handle.record_event(make_event);

    let seqs: Vec<_> = handle.snapshot().iter().map(|event| event.seq).collect();
    assert_eq!(seqs, vec![10, 11]);
}

#[test]
fn trace_buffer_handle_len_and_is_empty() {
    let handle = TraceBufferHandle::new(4);
    assert!(handle.is_empty());
    assert_eq!(handle.len(), 0);
    assert_eq!(handle.total_pushed(), 0);
    handle.push_event(make_event(1));
    assert!(!handle.is_empty());
    assert_eq!(handle.len(), 1);
    assert_eq!(handle.total_pushed(), 1);
}

#[test]
fn trace_buffer_handle_snapshot_empty() {
    let handle = TraceBufferHandle::new(4);
    let snap = handle.snapshot();
    assert!(snap.is_empty());
}

#[test]
fn trace_buffer_handle_total_pushed_tracks_evictions() {
    let handle = TraceBufferHandle::new(2);
    handle.push_event(make_event(1));
    handle.push_event(make_event(2));
    handle.push_event(make_event(3));
    assert_eq!(handle.total_pushed(), 3);
    assert_eq!(handle.len(), 2);
    let snap = handle.snapshot();
    assert_eq!(snap.len(), 2);
    assert_eq!(snap[0].seq, 2);
    assert_eq!(snap[1].seq, 3);
}

#[test]
fn trace_buffer_handle_record_event_serializes_seq_and_insertion() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    let handle = Arc::new(TraceBufferHandle::new(8));
    let slow_started = Arc::new(AtomicBool::new(false));

    let slow_handle = Arc::clone(&handle);
    let slow_started_flag = Arc::clone(&slow_started);
    let slow = thread::spawn(move || {
        slow_handle.record_event(|seq| {
            slow_started_flag.store(true, Ordering::Release);
            thread::sleep(Duration::from_millis(25));
            make_event(seq)
        });
    });

    while !slow_started.load(Ordering::Acquire) {
        thread::yield_now();
    }

    let fast_handle = Arc::clone(&handle);
    let fast = thread::spawn(move || {
        fast_handle.record_event(make_event);
    });

    slow.join().expect("slow trace recorder thread");
    fast.join().expect("fast trace recorder thread");

    let seqs: Vec<_> = handle.snapshot().iter().map(|event| event.seq).collect();
    assert_eq!(seqs, vec![0, 1]);
}

#[test]
fn handle_publication_is_inert_when_capture_is_disabled() {
    let trace = TraceBufferHandle::new(4);
    let task = TaskId::new_for_test(0, 1);
    let region = RegionId::new_for_test(0, 1);
    // Disabled capture must not attempt even a try-lock or reserve a sequence.
    let buffer = trace.inner.buffer.lock();
    assert_eq!(trace.try_begin_cancellation_publication(task), None);
    trace.try_finish_handle_cancellation_publication(
        0,
        task,
        region,
        Some(CancelReason::user("abort")),
        false,
    );
    drop(buffer);
    assert_eq!(trace.sequence_cursor(), 0);
    assert_eq!(trace.total_pushed(), 0);
    assert_eq!(
        trace
            .inner
            .lost_cancellation_publications
            .load(Ordering::Acquire),
        0
    );
}

#[test]
fn direct_publication_retains_the_last_completed_canonical_predecessor() {
    let trace = TraceBufferHandle::new(16);
    let task = TaskId::new_for_test(0, 1);
    let region = RegionId::new_for_test(0, 1);
    trace.enable_cancellation_publications();

    let first = trace
        .try_begin_direct_cancellation_publication(task)
        .unwrap();
    assert!(first.predecessor_supported);
    assert!(first.prior_request.is_none());
    let user = CancelReason::user("first cancellation");
    trace.try_finish_handle_cancellation_publication(
        first.start_sequence,
        task,
        region,
        Some(user.clone()),
        false,
    );

    // A no-op repeats the wake, but must not erase the earlier witness or
    // manufacture a canonical request with new attribution.
    let repeated = trace
        .try_begin_direct_cancellation_publication(task)
        .unwrap();
    assert!(repeated.predecessor_supported);
    assert_eq!(repeated.prior_request, Some(user.clone()));
    trace.try_finish_handle_cancellation_publication(
        repeated.start_sequence,
        task,
        region,
        None,
        false,
    );

    let strengthened = trace
        .try_begin_direct_cancellation_publication(task)
        .unwrap();
    assert!(strengthened.predecessor_supported);
    assert_eq!(strengthened.prior_request, Some(user.clone()));
    let shutdown = CancelReason::shutdown();
    trace.try_finish_handle_cancellation_publication(
        strengthened.start_sequence,
        task,
        region,
        Some(shutdown.clone()),
        false,
    );

    let next = trace
        .try_begin_direct_cancellation_publication(task)
        .unwrap();
    assert!(next.predecessor_supported);
    assert_eq!(next.prior_request, Some(shutdown));
    trace.try_finish_handle_cancellation_publication(
        next.start_sequence,
        task,
        region,
        None,
        false,
    );
    let (_, _, _, publications) = trace.snapshot_with_cancellation_publications();
    assert_eq!(publications.spans.len(), 2);
    assert_eq!(publications.spans[0].start_sequence, first.start_sequence);
    assert_eq!(
        publications.spans[1].start_sequence,
        strengthened.start_sequence
    );
    assert!(publications.spans[0].end_sequence.unwrap() < strengthened.start_sequence);
    assert_eq!(trace.total_pushed(), 2);
    assert_eq!(publications.dropped_spans, 0);
}

#[test]
fn direct_publication_never_treats_an_unknown_predecessor_as_a_first_request() {
    let task = TaskId::new_for_test(0, 1);
    let other = TaskId::new_for_test(1, 1);
    let region = RegionId::new_for_test(0, 1);
    for case in 0..6 {
        let trace = TraceBufferHandle::new(8);
        trace.enable_cancellation_publications();
        let previous = trace.try_begin_cancellation_publication(task).unwrap();
        match case {
            0 => {} // An overlapping publisher has not completed.
            1 => trace.try_finish_handle_cancellation_publication(
                previous,
                task,
                region,
                Some(CancelReason::user("unsupported predecessor")),
                true,
            ),
            2 => {
                // A completed span cannot authorize a request for another task.
                let mut request = None;
                trace.record_event(|seq| {
                    request = Some(seq);
                    TraceEvent::cancel_request(
                        seq,
                        Time::ZERO,
                        other,
                        region,
                        CancelReason::user("wrong task"),
                    )
                });
                trace.finish_cancellation_publication(
                    Some(previous),
                    request,
                    Some(Budget::INFINITE),
                    false,
                );
            }
            3..=5 => {
                trace.try_finish_handle_cancellation_publication(
                    previous,
                    task,
                    region,
                    Some(CancelReason::user("known predecessor")),
                    false,
                );
                match case {
                    // Losing the canonical event loses its attribution proof.
                    3 => trace.inner.buffer.lock().clear(),
                    // A lost capture attempt must remain a permanent refusal.
                    4 => {
                        let buffer = trace.inner.buffer.lock();
                        assert!(
                            trace
                                .try_begin_direct_cancellation_publication(task)
                                .is_none()
                        );
                        drop(buffer);
                    }
                    // Unsupported metadata cannot be skipped to recover an
                    // older, apparently valid request for this same task.
                    5 => {
                        let unknown = trace.try_begin_cancellation_publication(task).unwrap();
                        trace.try_finish_handle_cancellation_publication(
                            unknown, task, region, None, true,
                        );
                    }
                    _ => unreachable!(),
                }
            }
            _ => unreachable!(),
        }
        let next = trace
            .try_begin_direct_cancellation_publication(task)
            .unwrap();
        assert!(!next.predecessor_supported, "case {case}");
        assert!(next.prior_request.is_none(), "case {case}");
    }
}

#[test]
fn direct_publication_disabled_and_contended_boundaries_do_not_block_cancellation() {
    let task = TaskId::new_for_test(0, 1);
    let trace = TraceBufferHandle::new(4);
    {
        let buffer = trace.inner.buffer.lock();
        assert!(
            trace
                .try_begin_direct_cancellation_publication(task)
                .is_none()
        );
        drop(buffer);
    }
    assert_eq!(trace.sequence_cursor(), 0);
    assert_eq!(
        trace
            .inner
            .lost_cancellation_publications
            .load(Ordering::Acquire),
        0
    );
    trace.enable_cancellation_publications();
    {
        let publications = trace.inner.cancellation_publications.get().unwrap().lock();
        assert!(
            trace
                .try_begin_direct_cancellation_publication(task)
                .is_none()
        );
        drop(publications);
    }
    assert_eq!(trace.sequence_cursor(), 0);
    let (_, _, _, publications) = trace.snapshot_with_cancellation_publications();
    assert_eq!(publications.dropped_spans, 1);
    let next = trace
        .try_begin_direct_cancellation_publication(task)
        .unwrap();
    assert!(!next.predecessor_supported);
    assert!(next.prior_request.is_none());
}

#[test]
fn handle_publication_pairs_canonical_request_with_exact_boundaries() {
    let trace = TraceBufferHandle::new(4);
    trace.enable_cancellation_publications();
    let task = TaskId::new_for_test(0, 1);
    let region = RegionId::new_for_test(0, 1);
    let reason = CancelReason::user("abort").with_timestamp(Time::from_nanos(17));
    let start = trace.try_begin_cancellation_publication(task).unwrap();
    trace.try_finish_handle_cancellation_publication(
        start,
        task,
        region,
        Some(reason.clone()),
        false,
    );

    let (events, total, _, publications) = trace.snapshot_with_cancellation_publications();
    assert_eq!(events.len(), 1);
    assert_eq!(total, 1);
    assert_eq!(
        events[0],
        TraceEvent::cancel_request(
            events[0].seq,
            reason.timestamp,
            task,
            region,
            reason.clone()
        )
    );
    assert_eq!(publications.spans.len(), 1);
    assert_eq!(publications.dropped_spans, 0);
    let span = &publications.spans[0];
    assert_eq!(span.task, task);
    assert_eq!(span.start_sequence, start);
    assert_eq!(span.request_sequence, Some(events[0].seq));
    assert_eq!(span.cleanup_budget, Some(reason.cleanup_budget()));
    assert!(start < events[0].seq);
    assert!(span.end_sequence.is_some_and(|end| events[0].seq < end));
    assert!(!span.unsupported_mutation);
}

#[test]
fn handle_publication_discards_noop_but_retains_unsupported_mutation() {
    let trace = TraceBufferHandle::new(4);
    trace.enable_cancellation_publications();
    let task = TaskId::new_for_test(0, 1);
    let region = RegionId::new_for_test(0, 1);
    let start = trace.try_begin_cancellation_publication(task).unwrap();
    trace.try_finish_handle_cancellation_publication(start, task, region, None, false);
    let (_, _, _, publications) = trace.snapshot_with_cancellation_publications();
    assert!(publications.spans.is_empty());
    assert_eq!(publications.dropped_spans, 0);

    let start = trace.try_begin_cancellation_publication(task).unwrap();
    trace.try_finish_handle_cancellation_publication(start, task, region, None, true);
    let (events, total, _, publications) = trace.snapshot_with_cancellation_publications();
    assert!(events.is_empty());
    assert_eq!(total, 0);
    assert_eq!(publications.spans.len(), 1);
    assert_eq!(publications.dropped_spans, 0);
    let span = &publications.spans[0];
    assert!(span.unsupported_mutation);
    assert!(span.request_sequence.is_none());
    assert!(span.cleanup_budget.is_none());
    assert!(span.end_sequence.is_some_and(|end| start < end));
}

#[test]
fn handle_publication_never_waits_for_an_owned_capture_mutex() {
    let (sent, received) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = std::panic::catch_unwind(|| {
            for finish in [false, true] {
                for hold_buffer in [false, true] {
                    let trace = TraceBufferHandle::new(4);
                    trace.enable_cancellation_publications();
                    let task = TaskId::new_for_test(0, 1);
                    let region = RegionId::new_for_test(0, 1);
                    let start =
                        finish.then(|| trace.try_begin_cancellation_publication(task).unwrap());
                    let attempt = || {
                        if let Some(start) = start {
                            trace.try_finish_handle_cancellation_publication(
                                start,
                                task,
                                region,
                                Some(CancelReason::user("abort")),
                                false,
                            );
                        } else {
                            assert_eq!(trace.try_begin_cancellation_publication(task), None);
                        }
                    };
                    if hold_buffer {
                        trace.record_event(|seq| {
                            attempt();
                            make_event(seq)
                        });
                    } else {
                        let spans = trace.inner.cancellation_publications.get().unwrap().lock();
                        attempt();
                        drop(spans);
                    }
                    let (events, _, _, publications) =
                        trace.snapshot_with_cancellation_publications();
                    assert_eq!(publications.dropped_spans, 1);
                    assert!(
                        events
                            .iter()
                            .all(|event| event.kind != TraceEventKind::CancelRequest)
                    );
                    if finish {
                        assert_eq!(publications.spans.len(), 1);
                        assert!(publications.spans[0].end_sequence.is_none());
                    } else {
                        assert!(publications.spans.is_empty());
                    }
                }
            }
        });
        let _ = sent.send(result);
    });
    // This bounds a lock regression; exact ownership, not a delay, creates
    // the contention in every case above.
    let result = received
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("cancellation capture must not wait on either owned mutex");
    worker.join().unwrap();
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

#[test]
fn handle_publication_lost_witness_count_is_sticky_and_saturating() {
    let trace = TraceBufferHandle::new(1);
    trace.enable_cancellation_publications();
    let task = TaskId::new_for_test(0, 1);
    let region = RegionId::new_for_test(0, 1);
    trace
        .inner
        .lost_cancellation_publications
        .store(u64::MAX - 1, Ordering::Release);
    trace.record_event(|seq| {
        assert_eq!(trace.try_begin_cancellation_publication(task), None);
        assert_eq!(trace.try_begin_cancellation_publication(task), None);
        make_event(seq)
    });
    // Later successful capture and bounded witness eviction cannot erase or
    // wrap an earlier loss into a receipt that appears complete.
    for _ in 0..2 {
        let start = trace.try_begin_cancellation_publication(task).unwrap();
        trace.try_finish_handle_cancellation_publication(
            start,
            task,
            region,
            Some(CancelReason::user("abort")),
            false,
        );
    }
    let (_, _, _, publications) = trace.snapshot_with_cancellation_publications();
    assert_eq!(publications.spans.len(), 1);
    assert_eq!(publications.dropped_spans, u64::MAX);
}

#[cfg(feature = "full-runtime")]
#[test]
fn handle_publication_unfinished_capture_loss_survives_archive_roundtrip() {
    use crate::trace::capture::{
        ScheduleCaptureArchiveLimits, ScheduleCaptureError, ScheduleCaptureRecorder,
        ScheduleCaptureSnapshot,
    };

    let trace = TraceBufferHandle::new(16);
    let recorder = ScheduleCaptureRecorder::new(trace.clone(), 1);
    let task = TaskId::new_for_test(0, 1);
    let region = RegionId::new_for_test(0, 1);
    trace.record_event(|seq| TraceEvent::spawn(seq, Time::ZERO, task, region));
    recorder.record(Some(0), |seq| {
        TraceEvent::poll(seq, Time::ZERO, task, region)
    });
    recorder.record(Some(0), |seq| {
        TraceEvent::yield_task(seq, Time::ZERO, task, region)
    });
    let start = trace.try_begin_cancellation_publication(task).unwrap();
    trace.record_event(|seq| {
        trace.try_finish_handle_cancellation_publication(
            start,
            task,
            region,
            Some(CancelReason::user("abort")),
            false,
        );
        make_event(seq)
    });
    trace.record_completion_event_with_cancellation(
        Severity::Ok,
        Some(TerminalCancellationState {
            requested: false,
            reason: None,
        }),
        |seq| TraceEvent::complete(seq, Time::ZERO, task, region),
    );

    let snapshot = recorder.snapshot();
    assert!(snapshot.production_schedule().is_ok());
    let refusal = ScheduleCaptureError::CancellationWitnessesTruncated { dropped_spans: 1 };
    assert_eq!(
        snapshot
            .production_schedule_with_cancellation()
            .unwrap_err(),
        refusal
    );
    let limits = ScheduleCaptureArchiveLimits::default();
    let archive = snapshot.to_bytes(limits).unwrap();
    let restored = ScheduleCaptureSnapshot::from_bytes(archive.as_bytes(), limits).unwrap();
    assert_eq!(
        restored
            .production_schedule_with_cancellation()
            .unwrap_err(),
        refusal
    );
    assert_eq!(
        restored.to_bytes(limits).unwrap().as_bytes(),
        archive.as_bytes()
    );
}
