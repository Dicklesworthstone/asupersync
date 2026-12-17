#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::expect_fun_call,
    clippy::map_unwrap_or,
    clippy::cast_possible_wrap,
    clippy::future_not_send
)]
use super::*;

// =========================================================================
// Token Bucket Basic Tests
// =========================================================================

#[test]
fn new_limiter_has_burst_tokens() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 10,
        burst: 5,
        ..Default::default()
    });

    let tokens = rl.available_tokens();
    assert_eq!(tokens, 5);
}

#[test]
fn acquire_reduces_tokens() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 10,
        burst: 10,
        ..Default::default()
    });

    let now = Time::from_millis(0);
    assert!(rl.try_acquire(3, now));

    let tokens = rl.available_tokens();
    assert_eq!(tokens, 7);
}

#[test]
fn acquire_fails_when_insufficient_tokens() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 10,
        burst: 5,
        ..Default::default()
    });

    let now = Time::from_millis(0);

    // Use all tokens
    assert!(rl.try_acquire(5, now));

    // Should fail
    assert!(!rl.try_acquire(1, now));
}

#[test]
fn tokens_refill_over_time() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 10, // 10 per second
        period: Duration::from_secs(1),
        burst: 10,
        ..Default::default()
    });

    let now = Time::from_millis(0);

    // Exhaust tokens
    assert!(rl.try_acquire(10, now));
    assert!(!rl.try_acquire(1, now));

    // After 100ms, should have ~1 token
    let later = Time::from_millis(100);
    rl.refill(later);

    let tokens = rl.available_tokens();
    assert_eq!(
        tokens, 1,
        "Expected 1 token after 100ms refill, got {tokens}"
    );
}

#[test]
fn tokens_cap_at_burst() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 100,
        period: Duration::from_secs(1),
        burst: 10,
        ..Default::default()
    });

    let now = Time::from_millis(0);
    rl.refill(now);

    // Wait long time
    let later = Time::from_millis(10_000);
    rl.refill(later);

    // Should still only have burst tokens
    assert_eq!(rl.available_tokens(), 10);
}

#[test]
fn zero_cost_always_succeeds() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 10,
        burst: 0, // No burst capacity
        ..Default::default()
    });

    let now = Time::from_millis(0);

    // Zero cost should always succeed
    assert!(rl.try_acquire(0, now));
}

#[test]
fn try_acquire_defers_to_queued_waiter_when_count_lags() {
    // enqueue() pushes a waiter onto the wait queue BEFORE it bumps
    // pending_queue_count, so there is a window where the queue holds a
    // waiting entry (result == None) but the counter still reads 0. A
    // fast-path try_acquire must defer to that waiter for FIFO fairness, not
    // barge its token (d8ji01). Reconstruct the window directly: a queued
    // unprocessed entry with the counter left at 0, and tokens available.
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 10,
        burst: 10,
        wait_strategy: WaitStrategy::Block,
        ..Default::default()
    });
    let now = Time::from_millis(0);

    rl.wait_queue.write().push_back(QueueEntry {
        id: 1,
        cost: 1,
        generation: Some(0),
        enqueued_at_millis: 0,
        deadline_millis: u64::MAX,
        result: None,
    });
    assert_eq!(
        rl.pending_queue_count
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "test models the window before enqueue bumps the count",
    );

    assert!(
        !rl.try_acquire(1, now),
        "try_acquire must defer to a queued waiter even when the count lags",
    );
}

#[test]
fn reset_clears_pending_queue_state() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        burst: 1,
        wait_strategy: WaitStrategy::Block,
        ..Default::default()
    });

    let now = Time::from_millis(0);
    assert!(rl.try_acquire(1, now), "first token should be available");

    let entry_id = rl.enqueue(1, now).expect("second request should enqueue");
    assert_ne!(entry_id, u64::MAX, "enqueued entries use real IDs");
    assert_eq!(
        rl.pending_queue_count
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert_eq!(rl.wait_queue.read().len(), 1);

    rl.reset();

    assert_eq!(
        rl.pending_queue_count
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "reset must clear pending queue count"
    );
    assert!(
        rl.wait_queue.read().is_empty(),
        "reset must clear wait queue"
    );
    assert!(
        rl.available_tokens() == 1,
        "reset must restore full burst capacity"
    );
}

#[test]
fn reset_racing_cancel_never_wraps_the_pending_count() {
    // br-asupersync-r0x5ho: cancel_entry decremented the pending count after
    // releasing the queue lock, so a reset() zeroing it in between wrapped
    // it to u32::MAX and every later try_acquire failed. The window is a
    // few instructions wide, so this loops; a wrapped count is never a
    // legitimate value, whatever reset runs afterwards.
    let rl = Arc::new(RateLimiter::new(RateLimitPolicy {
        rate: 1,
        burst: 1,
        wait_strategy: WaitStrategy::Block,
        ..Default::default()
    }));
    let now = Time::from_millis(0);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let resetter = {
        let rl = Arc::clone(&rl);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                rl.reset();
            }
        })
    };
    for _ in 0..50_000 {
        let _ = rl.try_acquire(1, now);
        if let Ok(entry_id) = rl.enqueue(1, now) {
            rl.cancel_entry(entry_id, now);
        }
        let pending = rl
            .pending_queue_count
            .load(std::sync::atomic::Ordering::Relaxed);
        assert!(pending < 1 << 16, "pending count wrapped to {pending}");
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    resetter.join().expect("resetter thread");
    rl.reset();
    assert!(rl.try_acquire(1, now), "the fast path stays open");
}

#[test]
fn reset_racing_a_grant_leaves_the_bucket_full() {
    // br-asupersync-e9gn8y L3: reset refilled the bucket, released the
    // state lock, then cleared the queue. A process_queue in between
    // granted the queued waiter from the fresh tokens and the clear dropped
    // that grant, so the bucket stayed short after the reset. Either order
    // of the two whole operations leaves it full. The window is narrow,
    // so this loops.
    let now = Time::from_millis(0);
    for _ in 0..20_000 {
        let rl = Arc::new(RateLimiter::new(RateLimitPolicy {
            rate: 1,
            burst: 1,
            wait_strategy: WaitStrategy::Block,
            ..Default::default()
        }));
        assert!(rl.try_acquire(1, now));
        let entry_id = rl.enqueue(1, now).expect("queued behind the empty bucket");
        assert_ne!(entry_id, IMMEDIATE_ACQUIRE_SENTINEL);
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let granter = {
            let rl = Arc::clone(&rl);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                let _ = rl.process_queue(now);
            })
        };
        barrier.wait();
        rl.reset();
        granter.join().expect("granter thread");
        assert_eq!(
            rl.available_tokens(),
            1,
            "a grant the reset discarded kept its token"
        );
    }
}

#[test]
fn retry_after_counts_the_tokens_queued_waiters_take_first() {
    // br-asupersync-r0x5ho: with tokens free but a queued waiter needing
    // more, try_acquire refuses (FIFO) yet retry_after said ZERO, so a
    // caller backing off on it spun.
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 5,
        period: Duration::from_secs(1),
        burst: 5,
        wait_strategy: WaitStrategy::Block,
        ..Default::default()
    });
    let now = Time::from_millis(0);
    assert!(rl.try_acquire(2, now));
    let waiter = rl.enqueue(5, now).expect("enqueue the waiter");
    assert_ne!(
        waiter, IMMEDIATE_ACQUIRE_SENTINEL,
        "3 tokens cannot serve 5"
    );
    assert!(!rl.try_acquire(1, now), "the queued waiter goes first");
    // 5 queued + 1 requested - 3 free = 3 tokens at 5 per second.
    assert_eq!(rl.retry_after(1, now), Duration::from_millis(600));
}

#[test]
fn reset_clears_fractional_accumulator() {
    // Regression: reset() must zero the fractional accumulator so the
    // first refill period after reset starts fresh.
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_secs(10),
        burst: 10,
        ..Default::default()
    });

    // Drain all tokens and advance time to accumulate a fractional remainder.
    let t0 = Time::from_millis(0);
    assert!(rl.try_acquire(10, t0));

    // Advance 5 seconds: adds 0.5 tokens → 0 whole tokens, fractional = 5000.
    let t1 = Time::from_millis(5_000);
    rl.refill(t1);
    assert_eq!(
        rl.available_tokens(),
        0,
        "half-period yields no whole token"
    );

    rl.reset();

    // After reset, tokens should be full burst and fractional should be 0.
    assert_eq!(rl.available_tokens(), 10);

    // Drain again and advance exactly one period: should get exactly 1 token,
    // NOT 1 + leftover from stale fractional.
    let t2 = Time::from_millis(100_000);
    assert!(rl.try_acquire(10, t2));
    let t3 = Time::from_millis(110_000);
    rl.refill(t3);
    assert_eq!(
        rl.available_tokens(),
        1,
        "exactly one period after reset+drain must yield exactly 1 token"
    );
}

#[test]
fn sub_millisecond_period_refills_after_one_millisecond() {
    // br-asupersync-e9gn8y: a 100 us period truncated to 0 ms, so the
    // bucket never refilled and retry_after said Duration::MAX.
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_micros(100),
        burst: 1,
        ..Default::default()
    });
    let t0 = Time::from_millis(1_000);
    assert!(rl.try_acquire(1, t0));
    assert!(!rl.try_acquire(1, t0));
    assert_eq!(rl.retry_after(1, t0), Duration::from_millis(1));
    assert!(rl.try_acquire(1, Time::from_millis(1_001)));
}

#[test]
fn fractional_millisecond_period_admits_at_most_the_rate() {
    // br-asupersync-e9gn8y: a 1.9 ms period truncated to 1 ms admitted a
    // token every millisecond, 1.9 times the rate. Rounded up to 2 ms, it
    // never admits more than the rate.
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_micros(1_900),
        burst: 1,
        ..Default::default()
    });
    assert!(rl.try_acquire(1, Time::from_millis(1_000)));
    assert!(
        !rl.try_acquire(1, Time::from_millis(1_001)),
        "1 ms is less than one 1.9 ms period"
    );
    assert!(rl.try_acquire(1, Time::from_millis(1_002)));
}

#[test]
fn sliding_window_sub_millisecond_period_expires_entries() {
    // br-asupersync-e9gn8y: a 100 us period truncated to 0 ms, so no entry
    // ever expired and the window stayed full forever.
    let rl = SlidingWindowRateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_micros(100),
        ..Default::default()
    });
    let t0 = Time::from_millis(1_000);
    assert!(rl.try_acquire(1, t0));
    assert!(!rl.try_acquire(1, t0));
    assert_eq!(rl.time_until_available(1, t0), Duration::from_millis(1));
    assert!(rl.try_acquire(1, Time::from_millis(1_001)));
}

// =========================================================================
// Wait Strategy Tests
// =========================================================================

#[test]
fn reject_strategy_fails_immediately() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        burst: 1,
        wait_strategy: WaitStrategy::Reject,
        ..Default::default()
    });

    let now = Time::from_millis(0);

    // Use the token
    assert!(rl.try_acquire(1, now));

    // Next should fail
    assert!(!rl.try_acquire(1, now));
}

#[test]
fn enqueue_with_reject_strategy_returns_error() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        burst: 1,
        wait_strategy: WaitStrategy::Reject,
        ..Default::default()
    });

    let now = Time::from_millis(0);

    // Use the token
    assert!(rl.try_acquire(1, now));

    // Enqueue should return error
    let result = rl.enqueue(1, now);
    assert!(matches!(result, Err(RateLimitError::RateLimitExceeded)));
}

// =========================================================================
// Weighted Operations Tests
// =========================================================================

#[test]
fn weighted_operations_consume_multiple_tokens() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 100,
        burst: 10,
        ..Default::default()
    });

    let now = Time::from_millis(0);

    // Heavy operation costs 5 tokens
    assert!(rl.try_acquire(5, now));
    assert_eq!(rl.available_tokens(), 5);

    // Another heavy operation
    assert!(rl.try_acquire(5, now));
    assert_eq!(rl.available_tokens(), 0);

    // Cannot do even light operation
    assert!(!rl.try_acquire(1, now));
}

#[test]
fn call_panic_restores_consumed_tokens() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        burst: 1,
        period: Duration::from_secs(60),
        ..Default::default()
    });
    let now = Time::from_millis(0);

    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = rl.call(now, || -> Result<(), &'static str> {
            panic!("intentional rate-limit call panic")
        });
    }));
    assert!(panic.is_err(), "inner operation should panic");
    assert_eq!(
        rl.available_tokens(),
        1,
        "panic path must refund the consumed token"
    );

    let result = rl.call(now, || Ok::<u32, &'static str>(7));
    assert_eq!(result.unwrap(), 7);
}

// =========================================================================
// Time Until Available Tests
// =========================================================================

#[test]
fn time_until_available_when_empty() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 10, // 10 per second
        period: Duration::from_secs(1),
        burst: 10,
        ..Default::default()
    });

    let now = Time::from_millis(0);

    // Exhaust tokens
    assert!(rl.try_acquire(10, now));

    // Need 1 token = 100ms // ubs:ignore - test comment
    let wait = rl.time_until_available(1, now);
    assert!(
        wait.as_millis() >= 90 && wait.as_millis() <= 110,
        "Expected ~100ms, got {wait:?}"
    );
}

#[test]
fn time_until_available_zero_when_sufficient() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 100,
        burst: 10,
        ..Default::default()
    });

    let now = Time::from_millis(0);

    let wait = rl.time_until_available(5, now);
    assert_eq!(wait, Duration::ZERO);
}

#[test]
fn retry_after_uses_provided_time() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 10,
        period: Duration::from_secs(1),
        burst: 10,
        ..Default::default()
    });

    let now = Time::from_millis(0);
    assert!(rl.try_acquire(10, now));

    // Using the provided time (not system time)
    let retry = rl.retry_after(1, now);
    assert!(retry.as_millis() >= 90 && retry.as_millis() <= 110);

    // With later time, should be less
    let later = Time::from_millis(50);
    let retry_later = rl.retry_after(1, later);
    assert!(retry_later < retry);
}

// =========================================================================
// Metrics Tests
// =========================================================================

#[test]
fn metrics_initial_values() {
    let rl = RateLimiter::new(RateLimitPolicy {
        name: "test".into(),
        rate: 100,
        burst: 10,
        ..Default::default()
    });

    let m = rl.metrics();
    assert_eq!(m.total_allowed, 0);
    assert_eq!(m.total_rejected, 0);
    assert_eq!(m.total_waited, 0);
    assert_eq!(m.total_wait_time, Duration::ZERO);
    assert_eq!(m.max_wait_time, Duration::ZERO);
}

#[test]
fn metrics_track_allowed() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 100,
        burst: 10,
        ..Default::default()
    });

    let now = Time::from_millis(0);

    assert!(rl.try_acquire(1, now));
    assert!(rl.try_acquire(1, now));
    assert!(rl.try_acquire(1, now));

    assert_eq!(rl.metrics().total_allowed, 3);
}

// =========================================================================
// Queue Tests
// =========================================================================

#[test]
fn enqueue_immediate_acquisition_returns_sentinel() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 100,
        burst: 10,
        wait_strategy: WaitStrategy::Block,
        ..Default::default()
    });

    let now = Time::from_millis(0);

    // Should succeed immediately and return sentinel
    let result = rl.enqueue(1, now);
    assert_eq!(result, Ok(IMMEDIATE_ACQUIRE_SENTINEL));
}

#[test]
fn enqueue_adds_to_queue_when_exhausted() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_secs(1),
        burst: 1,
        wait_strategy: WaitStrategy::Block,
        ..Default::default()
    });

    let now = Time::from_millis(0);

    // Exhaust tokens
    assert!(rl.try_acquire(1, now));

    // Enqueue should succeed and return a real ID
    let result = rl.enqueue(1, now);
    assert!(result.is_ok());
    assert_ne!(result.unwrap(), IMMEDIATE_ACQUIRE_SENTINEL);
}

#[test]
fn queued_entry_ids_fail_closed_when_id_space_exhausts() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_secs(1),
        burst: 1,
        wait_strategy: WaitStrategy::Block,
        ..Default::default()
    });

    let now = Time::from_millis(0);
    assert!(rl.try_acquire(1, now), "first token should be consumed");

    let first_live_id = rl
        .enqueue(1, now)
        .expect("first queued entry should be accepted");
    assert_eq!(first_live_id, 0);

    let last_real_id = rl
        .enqueue(1, now)
        .expect("queue entry before wrap should be accepted");
    assert_eq!(last_real_id, 1);

    rl.next_id
        .store(IMMEDIATE_ACQUIRE_SENTINEL - 1, Ordering::Relaxed);

    let edge_id = rl
        .enqueue(1, now)
        .expect("queue entry at wrap edge should be accepted");
    assert_eq!(edge_id, IMMEDIATE_ACQUIRE_SENTINEL - 1);

    let exhausted = rl.enqueue(1, now);
    assert_eq!(
        exhausted,
        Err(RateLimitError::QueueIdExhausted),
        "allocator must fail closed instead of reusing queue IDs after exhaustion"
    );
    assert_ne!(edge_id, IMMEDIATE_ACQUIRE_SENTINEL);
    assert_ne!(edge_id, first_live_id);
    assert_ne!(edge_id, last_real_id);
}

#[test]
fn stale_queue_handle_cannot_alias_later_waiter_after_exhaustion() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_secs(1),
        burst: 1,
        wait_strategy: WaitStrategy::Block,
        ..Default::default()
    });

    let now = Time::from_millis(0);
    assert!(rl.try_acquire(1, now), "first token should be consumed");

    let stale_id = rl
        .enqueue(1, now)
        .expect("first queued entry should be accepted");
    assert_eq!(stale_id, 0);
    rl.cancel_entry(stale_id, now);

    rl.next_id
        .store(IMMEDIATE_ACQUIRE_SENTINEL - 1, Ordering::Relaxed);

    let live_id = rl
        .enqueue(1, now)
        .expect("last queue ID before exhaustion should still be usable");
    assert_eq!(live_id, IMMEDIATE_ACQUIRE_SENTINEL - 1);

    assert_eq!(
        rl.enqueue(1, now),
        Err(RateLimitError::QueueIdExhausted),
        "new waiters must not reuse a stale external handle after exhaustion"
    );

    rl.cancel_entry(stale_id, now);
    assert!(
        matches!(rl.check_entry(live_id, now), Ok(false)),
        "stale handle cancellation must not affect the later waiter"
    );
}

#[test]
fn process_queue_grants_when_tokens_available() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 10, // 10 per second
        period: Duration::from_secs(1),
        burst: 1,
        wait_strategy: WaitStrategy::Block,
        ..Default::default()
    });

    let now = Time::from_millis(0);

    // Exhaust tokens
    assert!(rl.try_acquire(1, now));

    // Enqueue
    let entry_id = rl.enqueue(1, now).unwrap();

    // Process at same time - should not grant
    assert!(rl.process_queue(now).is_none());

    // Process after 100ms - should grant (tokens refilled)
    let later = Time::from_millis(100);
    let granted = rl.process_queue(later);
    assert_eq!(granted, Some(entry_id));
}

#[test]
fn check_entry_returns_granted() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 10,
        period: Duration::from_secs(1),
        burst: 1,
        wait_strategy: WaitStrategy::Block,
        ..Default::default()
    });

    let now = Time::from_millis(0);
    assert!(rl.try_acquire(1, now));

    let entry_id = rl.enqueue(1, now).unwrap();

    // Still waiting at t=0
    let result = rl.check_entry(entry_id, now);
    assert!(matches!(result, Ok(false)));

    // Granted at t=100
    let later = Time::from_millis(100);
    let result = rl.check_entry(entry_id, later);
    assert!(matches!(result, Ok(true)));
}

#[test]
fn check_entry_timeout() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_secs(60), // Very slow refill
        burst: 1,
        wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(100)),
        ..Default::default()
    });

    let now = Time::from_millis(0);
    assert!(rl.try_acquire(1, now));

    let entry_id = rl.enqueue(1, now).unwrap();

    // Check after timeout
    let later = Time::from_millis(200);
    let result = rl.check_entry(entry_id, later);
    assert!(matches!(result, Err(RateLimitError::Timeout { .. })));
}

#[test]
fn check_entry_grants_when_tokens_refill_exactly_at_timeout_boundary() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_millis(100),
        burst: 1,
        wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(100)),
        ..Default::default()
    });

    let now = Time::from_millis(0);
    assert!(rl.try_acquire(1, now));

    let entry_id = rl.enqueue(1, now).unwrap();

    let boundary = Time::from_millis(100);
    let result = rl.check_entry(entry_id, boundary);
    assert!(
        matches!(result, Ok(true)),
        "entry should be granted when refill lands exactly on the timeout boundary, got {result:?}"
    );
}

#[test]
fn cancel_entry_triggers_cancelled_error() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_secs(60),
        burst: 1,
        wait_strategy: WaitStrategy::Block,
        ..Default::default()
    });

    let now = Time::from_millis(0);
    assert!(rl.try_acquire(1, now));

    let entry_id = rl.enqueue(1, now).unwrap();

    // Cancel
    rl.cancel_entry(entry_id, now);

    // Check - should return Cancelled
    let result = rl.check_entry(entry_id, now);
    assert!(matches!(result, Err(RateLimitError::Cancelled)));
}

#[test]
fn checked_timeout_behind_granted_is_immediately_removed() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_millis(100),
        burst: 1,
        wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(150)),
        ..Default::default()
    });

    let now = Time::from_millis(0);
    assert!(rl.try_acquire(1, now));

    let id1 = rl.enqueue(1, now).unwrap();
    let id2 = rl.enqueue(1, now).unwrap();

    let grant_time = Time::from_millis(100);
    assert_eq!(rl.process_queue(grant_time), Some(id1));
    assert_eq!(rl.wait_queue.read().len(), 2);

    let timeout_time = Time::from_millis(200);
    let result = rl.check_entry(id2, timeout_time);
    assert!(matches!(result, Err(RateLimitError::Timeout { .. })));
    assert_eq!(
        rl.wait_queue.read().len(),
        1,
        "timed-out entry is immediately removed; only the unconsumed granted entry remains"
    );

    let _ = rl.check_entry(id1, timeout_time);
    assert_eq!(
        rl.wait_queue.read().len(),
        0,
        "granted entry removed on claim"
    );
}

#[test]
fn try_acquire_clears_timed_out_queue_entries_before_rejecting_fast_path() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_millis(100),
        burst: 1,
        wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(10)),
        ..Default::default()
    });

    let now = Time::from_millis(0);
    assert!(rl.try_acquire(1, now));
    let _entry_id = rl.enqueue(1, now).expect("second request should enqueue");

    let later = Time::from_millis(200);
    assert!(
        rl.try_acquire(1, later),
        "timed-out queue entries must not permanently block later fast-path acquires"
    );
}

#[test]
fn try_acquire_processes_queue_grants_before_evaluating_fast_path() {
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_millis(100),
        burst: 1,
        wait_strategy: WaitStrategy::Block,
        ..Default::default()
    });

    let now = Time::from_millis(0);
    assert!(rl.try_acquire(1, now));
    let entry_id = rl.enqueue(1, now).expect("second request should enqueue");

    let later = Time::from_millis(100);
    assert!(
        !rl.try_acquire(1, later),
        "queued waiter must be granted before a new fast-path caller can consume refilled tokens"
    );
    assert!(
        matches!(rl.check_entry(entry_id, later), Ok(true)),
        "queued waiter should have been granted when try_acquire processed the queue"
    );
}

#[test]
fn metamorphic_appending_tail_waiters_preserves_first_fifo_grant() {
    let base = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_millis(100),
        burst: 1,
        wait_strategy: WaitStrategy::Block,
        ..Default::default()
    });
    let extended = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_millis(100),
        burst: 1,
        wait_strategy: WaitStrategy::Block,
        ..Default::default()
    });

    let now = Time::from_millis(0);
    assert!(base.try_acquire(1, now));
    assert!(extended.try_acquire(1, now));

    let base_head = base.enqueue(1, now).expect("head waiter should enqueue");
    let extended_head = extended
        .enqueue(1, now)
        .expect("head waiter should enqueue");
    let extended_tail = extended
        .enqueue(1, now)
        .expect("tail waiter should enqueue");

    let refill = Time::from_millis(100);
    assert_eq!(base.process_queue(refill), Some(base_head));
    assert_eq!(extended.process_queue(refill), Some(extended_head));

    assert!(
        matches!(base.check_entry(base_head, refill), Ok(true)),
        "single queued waiter should be granted on first refill"
    );
    assert!(
        matches!(extended.check_entry(extended_head, refill), Ok(true)),
        "head waiter must still win first refill after appending tail waiters"
    );
    assert!(
        matches!(extended.check_entry(extended_tail, refill), Ok(false)),
        "tail waiter must remain queued until a later refill"
    );
}

// =========================================================================
// Sliding Window Tests
// =========================================================================

#[test]
fn sliding_window_enforces_rate() {
    let rl = SlidingWindowRateLimiter::new(RateLimitPolicy {
        rate: 5,
        period: Duration::from_secs(1),
        ..Default::default()
    });

    let now = Time::from_millis(0);

    // 5 operations should succeed
    for _ in 0..5 {
        assert!(rl.try_acquire(1, now));
    }

    // 6th should fail
    assert!(!rl.try_acquire(1, now));
}

#[test]
fn sliding_window_clears_old_entries() {
    let rl = SlidingWindowRateLimiter::new(RateLimitPolicy {
        rate: 5,
        period: Duration::from_secs(1),
        ..Default::default()
    });

    let now = Time::from_millis(0);

    // Fill window
    for _ in 0..5 {
        assert!(rl.try_acquire(1, now));
    }

    // After period, should allow more
    let later = Time::from_millis(1100);
    assert!(rl.try_acquire(1, later));
}

#[test]
fn sliding_window_time_until_available() {
    let rl = SlidingWindowRateLimiter::new(RateLimitPolicy {
        name: "test".into(),
        rate: 5,
        period: Duration::from_secs(1),
        ..Default::default()
    });

    let now = Time::from_millis(0);

    // Fill window
    for _ in 0..5 {
        assert!(rl.try_acquire(1, now));
    }

    // Should need to wait for first entry to expire
    let wait = rl.time_until_available(1, now);
    assert!(
        wait >= Duration::from_millis(900) && wait <= Duration::from_millis(1100),
        "Expected ~1000ms, got {wait:?}"
    );
}

#[test]
fn sliding_window_max_rate_boundary_uses_wide_arithmetic() {
    let period = Duration::from_secs(1);
    let rl = SlidingWindowRateLimiter::new(RateLimitPolicy {
        rate: u32::MAX,
        period,
        ..Default::default()
    });
    let start = Time::from_millis(7);

    assert!(rl.try_acquire(u32::MAX - 1, start));
    assert!(rl.try_acquire(1, start), "exactly-at-limit cost must fit");
    assert!(
        !rl.try_acquire(1, start),
        "cost beyond u32::MAX rate must not be admitted by saturation"
    );
    assert_eq!(rl.time_until_available(1, start), period);

    let boundary = Time::from_millis(1_007);
    assert!(
        rl.try_acquire(1, boundary),
        "capacity must return exactly when the window expires"
    );
}

#[test]
fn sliding_window_extreme_policy_does_not_preallocate_from_limits() {
    let max_rate = SlidingWindowRateLimiter::new(RateLimitPolicy {
        rate: u32::MAX,
        ..Default::default()
    });
    let max_burst = SlidingWindowRateLimiter::new(RateLimitPolicy {
        burst: u32::MAX,
        ..Default::default()
    });

    assert_eq!(max_rate.window.read().entries.capacity(), 0);
    assert_eq!(max_burst.window.read().entries.capacity(), 0);
}

#[test]
fn sliding_window_cost_total_matches_a_full_resum() {
    // br-asupersync-e9gn8y L4: the window's cost was re-summed over every
    // entry on each call, O(rate) under the write lock. The running total
    // must make exactly the decisions the full re-sum made, through admits,
    // refusals, zero-cost calls, expiry and a reset.
    let policy = RateLimitPolicy {
        rate: 10,
        period: Duration::from_millis(100),
        ..Default::default()
    };
    let rl = SlidingWindowRateLimiter::new(policy.clone());
    let mut model: VecDeque<(u64, u32)> = VecDeque::new();
    let (mut admitted, mut refused) = (0, 0);
    for step in 0..200u64 {
        let now = step * 7;
        let cost = u32::try_from(step % 5).unwrap();
        if step == 120 {
            rl.reset();
            model.clear();
        }
        model.retain(|&(t, _)| now - t < 100);
        let used: u64 = model.iter().map(|&(_, c)| u64::from(c)).sum();
        let expected = used + u64::from(cost) <= u64::from(policy.rate);
        let expected_wait = if expected {
            Duration::ZERO
        } else {
            let needed = used + u64::from(cost) - u64::from(policy.rate);
            let mut freed = 0;
            let (t, _) = model
                .iter()
                .find(|&&(_, c)| {
                    freed += u64::from(c);
                    freed >= needed
                })
                .copied()
                .expect("a refused cost within the rate frees up");
            Duration::from_millis(t + 100 - now)
        };
        assert_eq!(
            rl.time_until_available(cost, Time::from_millis(now)),
            expected_wait,
            "step {step}: wait for cost {cost} with {used} in the window"
        );
        assert_eq!(
            rl.try_acquire(cost, Time::from_millis(now)),
            expected,
            "step {step}: cost {cost} with {used} in the window"
        );
        if expected {
            admitted += 1;
            if cost > 0 {
                model.push_back((now, cost));
            }
        } else {
            refused += 1;
        }
        let window = rl.window.read();
        assert_eq!(window.entries, model, "step {step}");
        assert_eq!(
            window.cost,
            model.iter().map(|&(_, c)| u64::from(c)).sum::<u64>(),
            "step {step}"
        );
    }
    assert!(
        admitted > 50 && refused > 20,
        "{admitted} admitted, {refused} refused"
    );
}

#[test]
fn sliding_window_period_overflow_does_not_wrap() {
    let overflowing_millis = Duration::new(18_446_744_073_709_551, 616_000_000);
    let rl = SlidingWindowRateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: overflowing_millis,
        ..Default::default()
    });

    let now = Time::from_millis(0);
    assert!(rl.try_acquire(1, now));
    // With saturating conversion this second acquire must be rejected:
    // the first entry remains inside the (effectively max) window.
    assert!(!rl.try_acquire(1, Time::from_millis(1)));
}

// =========================================================================
// Registry Tests
// =========================================================================

#[test]
fn registry_creates_named_limiters() {
    let registry = RateLimiterRegistry::new(RateLimitPolicy::default());

    let l1 = registry.get_or_create("api-a");
    let l2 = registry.get_or_create("api-b");
    let l3 = registry.get_or_create("api-a");

    assert!(Arc::ptr_eq(&l1, &l3));
    assert!(!Arc::ptr_eq(&l1, &l2));
}

#[test]
fn registry_uses_provided_name() {
    let registry = RateLimiterRegistry::new(RateLimitPolicy::default());

    let l = registry.get_or_create("my-api");
    assert_eq!(l.name(), "my-api");
}

#[test]
fn registry_custom_policy() {
    let registry = RateLimiterRegistry::new(RateLimitPolicy::default());

    let l = registry.get_or_create_with(
        "custom",
        RateLimitPolicy {
            rate: 1000,
            burst: 500,
            ..Default::default()
        },
    );

    assert_eq!(l.available_tokens(), 500);
}

#[test]
fn registry_remove() {
    let registry = RateLimiterRegistry::new(RateLimitPolicy::default());

    let l1 = registry.get_or_create("temp");
    let removed = registry.remove("temp");

    assert!(removed.is_some());
    assert!(Arc::ptr_eq(&l1, &removed.unwrap()));
    assert!(registry.remove("temp").is_none());
}

#[test]
fn registry_all_metrics() {
    let registry = RateLimiterRegistry::new(RateLimitPolicy::default());

    let l1 = registry.get_or_create("api-1");
    let l2 = registry.get_or_create("api-2");

    let now = Time::from_millis(0);
    assert!(l1.try_acquire(1, now));
    assert!(l2.try_acquire(2, now));

    let all = registry.all_metrics();
    assert_eq!(all.len(), 2);
    assert_eq!(all.get("api-1").unwrap().total_allowed, 1);
    assert_eq!(all.get("api-2").unwrap().total_allowed, 1);
}

// =========================================================================
// Concurrent Access Tests
// =========================================================================

#[test]
fn concurrent_acquire_safe() {
    use std::sync::atomic::AtomicU32;
    use std::thread;

    let rl = Arc::new(RateLimiter::new(RateLimitPolicy {
        rate: 1000,
        burst: 1000,
        ..Default::default()
    }));

    let now = Time::from_millis(0);
    let acquired = Arc::new(AtomicU32::new(0));

    let handles: Vec<_> = (0..10)
        .map(|_| {
            let rl = rl.clone();
            let acq = acquired.clone();
            thread::spawn(move || {
                for _ in 0..100 {
                    if rl.try_acquire(1, now) {
                        acq.fetch_add(1, Ordering::SeqCst);
                    }
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }

    // Should have acquired exactly burst amount
    assert_eq!(acquired.load(Ordering::SeqCst), 1000);
}

// =========================================================================
// Builder Tests
// =========================================================================

#[test]
fn builder_creates_policy() {
    let policy = RateLimitPolicyBuilder::new()
        .name("test")
        .rate(50)
        .period(Duration::from_millis(500))
        .burst(20)
        .default_cost(2)
        .wait_strategy(WaitStrategy::Reject)
        .build();

    assert_eq!(policy.name, "test");
    assert_eq!(policy.rate, 50);
    assert_eq!(policy.period, Duration::from_millis(500));
    assert_eq!(policy.burst, 20);
    assert_eq!(policy.default_cost, 2);
    assert!(matches!(policy.wait_strategy, WaitStrategy::Reject));
}

// =========================================================================
// Error Display Tests
// =========================================================================

#[test]
fn error_display() {
    let exceeded: RateLimitError<&str> = RateLimitError::RateLimitExceeded;
    assert!(exceeded.to_string().contains("exceeded"));

    let exhausted: RateLimitError<&str> = RateLimitError::QueueIdExhausted;
    assert!(exhausted.to_string().contains("queue ID space exhausted"));

    let timeout: RateLimitError<&str> = RateLimitError::Timeout {
        waited: Duration::from_millis(100),
    };
    assert!(timeout.to_string().contains("timeout"));

    let cancelled: RateLimitError<&str> = RateLimitError::Cancelled;
    assert!(cancelled.to_string().contains("cancelled"));

    let inner: RateLimitError<&str> = RateLimitError::Inner("inner error");
    assert_eq!(inner.to_string(), "inner error");
}

#[test]
fn rate_limit_error_debug_clone_eq() {
    let e = RateLimitError::<String>::RateLimitExceeded;
    let dbg = format!("{e:?}");
    assert!(dbg.contains("RateLimitExceeded"), "{dbg}");
    let cloned = e.clone();
    assert_eq!(e, cloned);

    let e2 = RateLimitError::<String>::Timeout {
        waited: Duration::from_millis(200),
    };
    assert_ne!(e, e2);
}

#[test]
fn test_slow_rate_starvation() {
    // Rate: 0.5 per second (1 per 2000ms)
    // 0.5 tokens/sec = 0.0005 tokens/ms
    let rl = RateLimiter::new(RateLimitPolicy {
        rate: 1,
        period: Duration::from_secs(2),
        burst: 1,
        ..Default::default()
    });

    let now = Time::from_millis(0);
    // Consume burst
    assert!(rl.try_acquire(1, now));

    // Poll every 1ms for 4 seconds.
    // Should accrue ~2 tokens.
    let mut acquired = false;
    let mut t = now;

    for _ in 0..4000 {
        t = Time::from_millis(t.as_millis() + 1);
        // Try to acquire 1 token
        if rl.try_acquire(1, t) {
            acquired = true;
            break;
        }
    }

    assert!(
        acquired,
        "Failed to acquire token due to precision loss starvation"
    );
}

mod queued_acquisition_ownership {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::{Barrier, mpsc};
    use std::time::Instant;

    fn limiter(rate: u32, burst: u32) -> RateLimiter {
        RateLimiter::new(RateLimitPolicy {
            rate,
            period: Duration::from_secs(1),
            burst,
            ..Default::default()
        })
    }

    #[test]
    fn immediate_guard_refunds_or_transfers_its_credit_exactly_once() {
        let rl = limiter(0, 3);
        let now = Time::ZERO;

        let guard = rl.acquire_queued_bounded(2, now, 0).unwrap();
        assert_eq!(rl.available_tokens(), 1);
        assert!(rl.wait_queue.read().is_empty());
        drop(guard);
        assert_eq!(rl.available_tokens(), 3);

        let mut guard = rl.acquire_queued_bounded(2, now, 0).unwrap();
        let permit = guard.poll_claim(now).unwrap().expect("immediate permit");
        assert!(matches!(
            guard.poll_claim(now),
            Err(RateLimitError::Cancelled)
        ));
        assert!(rl.try_acquire(1, now));
        drop(guard);
        assert_eq!(rl.available_tokens(), 0, "only the permit owns the credit");
        drop(permit);
        assert_eq!(rl.available_tokens(), 2);

        let mut guard = rl.acquire_queued(2, now).unwrap();
        guard.poll_claim(now).unwrap().unwrap().commit();
        drop(guard);
        assert_eq!(rl.available_tokens(), 0, "committed credit stays consumed");
        assert!(matches!(
            rl.acquire_queued_bounded(1, now, 0),
            Err(RateLimitError::RateLimitExceeded)
        ));
        assert!(rl.wait_queue.read().is_empty());
    }

    #[test]
    fn dropping_a_pending_guard_releases_capacity_and_wait_accounting() {
        let rl = limiter(0, 2);
        assert!(rl.try_acquire(2, Time::ZERO));

        let mut guard = rl.acquire_queued_bounded(2, Time::ZERO, 1).unwrap();
        assert!(guard.poll_claim(Time::from_millis(9)).unwrap().is_none());
        assert!(matches!(
            rl.acquire_queued_bounded(1, Time::from_millis(9), 1),
            Err(RateLimitError::RateLimitExceeded)
        ));
        assert_eq!(rl.wait_queue.read().len(), 1);
        assert_eq!(rl.pending_queue_count.load(Ordering::Relaxed), 1);
        drop(guard);

        assert!(rl.wait_queue.read().is_empty());
        assert_eq!(rl.pending_queue_count.load(Ordering::Relaxed), 0);
        assert_eq!(rl.metrics().total_wait_time, Duration::from_millis(9));
        assert_eq!(rl.available_tokens(), 0, "an ungranted entry has no refund");
        drop(
            rl.acquire_queued_bounded(1, Time::from_millis(9), 1)
                .unwrap(),
        );
        assert!(rl.wait_queue.read().is_empty());
    }

    #[test]
    fn a_grant_keeps_queue_capacity_until_claim_and_refunds_only_via_its_owner() {
        let rl = limiter(1, 1);
        assert!(rl.try_acquire(1, Time::ZERO));
        let mut first = rl.acquire_queued_bounded(1, Time::ZERO, 1).unwrap();
        let granted_at = Time::from_millis(1000);
        assert!(rl.process_queue(granted_at).is_some());
        assert_eq!(rl.pending_queue_count.load(Ordering::Relaxed), 0);
        assert_eq!(rl.wait_queue.read().len(), 1);
        assert!(matches!(
            rl.acquire_queued_bounded(1, granted_at, 1),
            Err(RateLimitError::RateLimitExceeded)
        ));

        let permit = first.poll_claim(granted_at).unwrap().unwrap();
        assert!(rl.wait_queue.read().is_empty());
        let mut second = rl.acquire_queued_bounded(1, granted_at, 1).unwrap();
        drop(first);
        assert_eq!(rl.available_tokens(), 0);
        assert!(second.poll_claim(granted_at).unwrap().is_none());
        drop(permit);

        second.poll_claim(granted_at).unwrap().unwrap().commit();
        drop(second);
        assert_eq!(rl.available_tokens(), 0);
        assert!(rl.wait_queue.read().is_empty());
    }

    #[test]
    fn dropping_an_unclaimed_grant_hands_its_credit_to_the_next_waiter() {
        let rl = limiter(1, 2);
        assert!(rl.try_acquire(2, Time::ZERO));
        let first = rl.acquire_queued_bounded(2, Time::ZERO, 2).unwrap();
        let mut second = rl.acquire_queued_bounded(1, Time::ZERO, 2).unwrap();
        let granted_at = Time::from_millis(2000);
        assert!(rl.process_queue(granted_at).is_some());
        assert_eq!(rl.available_tokens(), 0);
        assert_eq!(rl.pending_queue_count.load(Ordering::Relaxed), 1);

        drop(first);
        assert_eq!(rl.wait_queue.read().len(), 1);
        assert_eq!(rl.pending_queue_count.load(Ordering::Relaxed), 0);
        assert_eq!(rl.available_tokens(), 1);
        let permit = second.poll_claim(granted_at).unwrap().unwrap();
        drop(second);
        assert_eq!(rl.available_tokens(), 1);
        permit.commit();
        assert_eq!(rl.available_tokens(), 1);
        assert!(rl.wait_queue.read().is_empty());
    }

    #[test]
    fn queued_ownership_preserves_weighted_fifo_until_the_head_is_cancelled() {
        let rl = limiter(1, 3);
        assert!(rl.try_acquire(3, Time::ZERO));
        let head = rl.acquire_queued_bounded(3, Time::ZERO, 2).unwrap();
        let mut tail = rl.acquire_queued_bounded(1, Time::ZERO, 2).unwrap();
        let now = Time::from_millis(2000);

        assert!(tail.poll_claim(now).unwrap().is_none());
        assert_eq!(rl.available_tokens(), 2);
        assert!(!rl.try_acquire(1, now), "new work cannot bypass the head");
        drop(head);
        tail.poll_claim(now).unwrap().unwrap().commit();
        assert_eq!(rl.available_tokens(), 1);
        assert!(rl.wait_queue.read().is_empty());
    }

    #[test]
    fn timeout_records_count_toward_the_bound_until_observed_or_dropped() {
        let rl = RateLimiter::new(RateLimitPolicy {
            rate: 0,
            burst: 1,
            wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(10)),
            ..Default::default()
        });
        assert!(rl.try_acquire(1, Time::ZERO));
        let mut first = rl.acquire_queued_bounded(1, Time::ZERO, 1).unwrap();
        let deadline = Time::from_millis(10);
        assert!(rl.process_queue(deadline).is_none());
        assert_eq!(rl.pending_queue_count.load(Ordering::Relaxed), 0);
        assert_eq!(rl.wait_queue.read().len(), 1);
        assert!(matches!(
            rl.acquire_queued_bounded(1, deadline, 1),
            Err(RateLimitError::RateLimitExceeded)
        ));
        assert!(matches!(
            first.poll_claim(deadline),
            Err(RateLimitError::Timeout { waited }) if waited == Duration::from_millis(10)
        ));
        assert!(matches!(
            first.poll_claim(deadline),
            Err(RateLimitError::Cancelled)
        ));
        drop(first);
        assert!(rl.wait_queue.read().is_empty());

        let second = rl.acquire_queued_bounded(1, deadline, 1).unwrap();
        assert!(rl.process_queue(Time::from_millis(20)).is_none());
        assert_eq!(rl.wait_queue.read().len(), 1);
        drop(second);
        assert!(rl.wait_queue.read().is_empty());
        assert_eq!(rl.available_tokens(), 0, "timeouts never refund tokens");
    }

    #[test]
    fn a_grant_at_the_deadline_wins_over_timeout() {
        let rl = RateLimiter::new(RateLimitPolicy {
            rate: 100,
            period: Duration::from_secs(1),
            burst: 1,
            wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(10)),
            ..Default::default()
        });
        assert!(rl.try_acquire(1, Time::ZERO));
        let mut guard = rl.acquire_queued_bounded(1, Time::ZERO, 1).unwrap();
        guard
            .poll_claim(Time::from_millis(10))
            .unwrap()
            .expect("tokens become available at the deadline")
            .commit();
        assert!(rl.wait_queue.read().is_empty());
        assert_eq!(rl.available_tokens(), 0);
    }

    #[test]
    fn a_reset_invalidates_a_queued_guard_without_refunding_new_work() {
        let rl = limiter(0, 1);
        assert!(rl.try_acquire(1, Time::ZERO));
        let mut guard = rl.acquire_queued_bounded(1, Time::ZERO, 1).unwrap();
        rl.reset();
        assert!(rl.try_acquire(1, Time::ZERO));
        assert!(matches!(
            guard.poll_claim(Time::ZERO),
            Err(RateLimitError::Cancelled)
        ));
        drop(guard);
        assert!(rl.wait_queue.read().is_empty());
        assert_eq!(rl.pending_queue_count.load(Ordering::Relaxed), 0);
        assert_eq!(rl.available_tokens(), 0);
    }

    #[test]
    fn reset_does_not_let_old_permits_refund_new_consumption() {
        let rl = limiter(0, 3);
        let old = rl.acquire_permit(3, Time::ZERO).unwrap();
        rl.reset();
        let current = rl.acquire_permit(1, Time::ZERO).unwrap();
        assert!(rl.try_acquire(2, Time::ZERO));

        drop(old);
        assert_eq!(
            rl.available_tokens(),
            0,
            "old credit must not replenish the reset"
        );
        assert!(!rl.try_acquire(1, Time::ZERO));
        drop(current);
        assert_eq!(
            rl.available_tokens(),
            1,
            "current-generation refunds still work"
        );
        assert!(rl.try_acquire(1, Time::ZERO));
        assert!(!rl.try_acquire(1, Time::ZERO));
    }

    #[test]
    fn reset_does_not_let_immediate_queue_guards_refund_new_consumption() {
        for bounded in [false, true] {
            let rl = limiter(0, 2);
            let old = if bounded {
                rl.acquire_queued_bounded(2, Time::ZERO, 0).unwrap()
            } else {
                rl.acquire_queued(2, Time::ZERO).unwrap()
            };
            assert!(
                rl.wait_queue.read().is_empty(),
                "the grant uses the sentinel"
            );
            rl.reset();
            assert!(rl.try_acquire(2, Time::ZERO));
            drop(old);
            assert_eq!(rl.available_tokens(), 0, "bounded={bounded}");
            assert!(!rl.try_acquire(1, Time::ZERO));
        }
    }

    #[test]
    fn claiming_an_immediate_guard_after_reset_keeps_its_original_credit() {
        let rl = limiter(0, 2);
        let mut old = rl.acquire_queued_bounded(2, Time::ZERO, 0).unwrap();
        rl.reset();
        assert!(rl.try_acquire(2, Time::ZERO));

        let permit = old
            .poll_claim(Time::ZERO)
            .unwrap()
            .expect("an already granted reservation stays usable after reset");
        drop(old);
        assert_eq!(rl.available_tokens(), 0);
        drop(permit);
        assert_eq!(
            rl.available_tokens(),
            0,
            "claim must not adopt the reset generation"
        );
        assert!(!rl.try_acquire(1, Time::ZERO));
    }

    #[test]
    fn a_claimed_queued_grant_cannot_refund_a_later_reset() {
        let rl = limiter(0, 2);
        let held = rl.acquire_permit(2, Time::ZERO).unwrap();
        let mut queued = rl.acquire_queued_bounded(2, Time::ZERO, 1).unwrap();
        assert!(queued.poll_claim(Time::ZERO).unwrap().is_none());
        drop(held);
        let permit = queued
            .poll_claim(Time::ZERO)
            .unwrap()
            .expect("refunded tokens grant the waiting owner");
        drop(queued);
        assert!(rl.wait_queue.read().is_empty());

        rl.reset();
        assert!(rl.try_acquire(2, Time::ZERO));
        drop(permit);
        assert_eq!(rl.available_tokens(), 0);
        assert_eq!(rl.pending_queue_count.load(Ordering::Relaxed), 0);
        assert!(!rl.try_acquire(1, Time::ZERO));
    }

    #[test]
    fn dropping_a_pre_reset_queue_grant_cannot_fund_a_new_waiter() {
        let rl = limiter(0, 1);
        let held = rl.acquire_permit(1, Time::ZERO).unwrap();
        let old = rl.acquire_queued_bounded(1, Time::ZERO, 1).unwrap();
        drop(held);
        assert!(rl.process_queue(Time::ZERO).is_some());
        assert_eq!(
            rl.wait_queue.read().len(),
            1,
            "old grant is still unclaimed"
        );
        assert_eq!(rl.available_tokens(), 0);

        rl.reset();
        assert!(rl.try_acquire(1, Time::ZERO));
        let mut current = rl.acquire_queued_bounded(1, Time::ZERO, 1).unwrap();
        drop(old);
        assert!(current.poll_claim(Time::ZERO).unwrap().is_none());
        assert_eq!(rl.available_tokens(), 0);
        assert_eq!(rl.pending_queue_count.load(Ordering::Relaxed), 1);
        drop(current);
        assert!(rl.wait_queue.read().is_empty());
        assert_eq!(rl.pending_queue_count.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn token_bucket_generation_exhaustion_never_aliases_old_permits() {
        let rl = limiter(0, 2);
        rl.state.lock().generation = Some(u64::MAX);
        let old = rl.acquire_permit(2, Time::ZERO).unwrap();
        rl.reset();
        assert!(rl.try_acquire(2, Time::ZERO));
        drop(old);
        assert_eq!(rl.available_tokens(), 0);

        rl.reset();
        let exhausted = rl.acquire_permit(2, Time::ZERO).unwrap();
        drop(exhausted);
        assert_eq!(
            rl.available_tokens(),
            0,
            "exhausted generations cannot refund"
        );
        rl.reset();
        drop(rl.acquire_queued_bounded(2, Time::ZERO, 0).unwrap());
        assert_eq!(
            rl.available_tokens(),
            0,
            "sentinel refunds also fail closed"
        );
    }

    #[test]
    fn concurrent_bounded_admission_cannot_overfill_the_queue() {
        const CALLERS: usize = 8;
        const LIMIT: usize = 3;
        let rl = limiter(0, 1);
        assert!(rl.try_acquire(1, Time::ZERO));
        let admitted = AtomicUsize::new(0);
        let barrier = Barrier::new(CALLERS + 1);

        let (retained, pending, outcomes) = std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for _ in 0..CALLERS {
                let rl = &rl;
                let admitted = &admitted;
                let barrier = &barrier;
                workers.push(scope.spawn(move || {
                    let guard = rl.acquire_queued_bounded(1, Time::ZERO, LIMIT);
                    if guard.is_ok() {
                        admitted.fetch_add(1, Ordering::SeqCst);
                    }
                    let expected_error = matches!(&guard, Err(RateLimitError::RateLimitExceeded));
                    // Every successful guard remains alive until the observer
                    // measures the queue, so admissions cannot reuse slots.
                    barrier.wait();
                    barrier.wait();
                    let granted = guard.is_ok();
                    drop(guard);
                    (granted, expected_error)
                }));
            }
            barrier.wait();
            let retained = rl.wait_queue.read().len();
            let pending = rl.pending_queue_count.load(Ordering::Relaxed);
            // Release workers before making assertions, including on failure.
            barrier.wait();
            let outcomes = workers
                .into_iter()
                .map(|worker| worker.join().expect("queue admission worker"))
                .collect::<Vec<_>>();
            (retained, pending, outcomes)
        });

        assert_eq!(admitted.load(Ordering::SeqCst), LIMIT);
        assert_eq!(retained, LIMIT);
        assert_eq!(pending as usize, LIMIT);
        assert!(
            outcomes
                .iter()
                .all(|(granted, rejected)| granted != rejected)
        );
        assert_eq!(rl.metrics().total_waited, LIMIT as u64);
        assert_eq!(rl.metrics().total_rejected, (CALLERS - LIMIT) as u64);
        assert_eq!(rl.next_id.load(Ordering::Relaxed), LIMIT as u64);
        assert!(rl.wait_queue.read().is_empty());
        assert_eq!(rl.pending_queue_count.load(Ordering::Relaxed), 0);
    }

    fn native_cancelled_owner(multi_thread: bool, grant_before_cancel: bool) {
        use crate::Cx;
        use crate::channel::oneshot;
        use crate::runtime::{RuntimeBuilder, yield_now};
        use std::future::{Future, poll_fn};

        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let runner = std::thread::spawn(move || {
            let builder = if multi_thread {
                RuntimeBuilder::multi_thread().worker_threads(2)
            } else {
                RuntimeBuilder::current_thread()
            };
            let runtime = builder.build().expect("build native rate-limit runtime");
            runtime.block_on(runtime.handle().spawn(async move {
                let cx = Cx::current().expect("native task context");
                let rl = Arc::new(limiter(1, 1));
                assert!(rl.try_acquire(1, Time::ZERO));
                let parked = Arc::new(AtomicBool::new(false));
                let child_parked = Arc::clone(&parked);
                let child_rl = Arc::clone(&rl);
                let (_hold_tx, mut hold_rx) = oneshot::channel::<()>();
                let child = cx
                    .spawn(move |child_cx| async move {
                        let guard = child_rl
                            .acquire_queued_bounded(1, Time::ZERO, 1)
                            .expect("queue the cancellable owner");
                        let mut wait = std::pin::pin!(hold_rx.recv(&child_cx));
                        let result = poll_fn(|task_cx| {
                            let result = wait.as_mut().poll(task_cx);
                            if result.is_pending() {
                                child_parked.store(true, Ordering::SeqCst);
                            }
                            result
                        })
                        .await;
                        assert!(result.is_err(), "the owner must observe cancellation");
                        drop(guard);
                    })
                    .expect("spawn queued acquisition owner");

                let started = Instant::now();
                while !parked.load(Ordering::SeqCst) {
                    assert!(
                        started.elapsed() < Duration::from_secs(5),
                        "owner must park while retaining its queue entry"
                    );
                    yield_now().await;
                }
                assert_eq!(rl.wait_queue.read().len(), 1);
                if grant_before_cancel {
                    assert!(rl.process_queue(Time::from_millis(1000)).is_some());
                    assert_eq!(rl.pending_queue_count.load(Ordering::Relaxed), 0);
                } else {
                    assert_eq!(rl.pending_queue_count.load(Ordering::Relaxed), 1);
                }

                let mut child = if multi_thread {
                    std::thread::spawn(move || {
                        child.abort();
                        child
                    })
                    .join()
                    .expect("cross-thread cancellation request")
                } else {
                    child.abort();
                    child
                };
                child.join(&cx).await.expect("join cancelled queue owner");
                assert!(rl.wait_queue.read().is_empty());
                assert_eq!(rl.pending_queue_count.load(Ordering::Relaxed), 0);
                assert_eq!(rl.available_tokens(), u32::from(grant_before_cancel));
                drop(
                    rl.acquire_queued_bounded(1, Time::ZERO, 1)
                        .expect("cancelled owner released queue capacity"),
                );
                assert!(rl.wait_queue.read().is_empty());
            }));

            let started = Instant::now();
            while !runtime.is_quiescent() {
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "cancelled rate-limit owner must retire"
                );
                std::thread::yield_now();
            }
            assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
            drop(runtime);
            done_tx
                .send(())
                .expect("native test observer remains alive");
        });

        match done_rx.recv_timeout(Duration::from_secs(20)) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                runner.join().expect("native rate-limit scenario must pass");
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("native rate-limit cancellation exceeded its watchdog");
            }
        }
    }

    #[test]
    fn native_cancelled_queue_owners_release_pending_and_granted_credit() {
        for multi_thread in [false, true] {
            for grant_before_cancel in [false, true] {
                native_cancelled_owner(multi_thread, grant_before_cancel);
            }
        }
    }
}

mod sliding_window_permit_tests {
    use super::*;

    fn sliding(rate: u32) -> SlidingWindowRateLimiter {
        SlidingWindowRateLimiter::new(RateLimitPolicy {
            rate,
            period: Duration::from_millis(100),
            ..Default::default()
        })
    }

    #[test]
    fn sliding_refunds_one_equivalent_charge_without_returning_committed_quota() {
        let limiter = sliding(7);
        let first = limiter.acquire_permit(2, Time::from_millis(20)).unwrap();
        let second = limiter.acquire_permit(2, Time::from_millis(20)).unwrap();
        assert!(limiter.try_acquire(3, Time::from_millis(20)));
        assert!(!limiter.try_acquire(1, Time::from_millis(20)));

        drop(second);
        assert_eq!(limiter.window.read().cost, 5);
        assert!(limiter.try_acquire(2, Time::from_millis(20)));
        drop(first);
        assert_eq!(limiter.window.read().cost, 5);
        assert!(limiter.try_acquire(2, Time::from_millis(20)));
        assert!(!limiter.try_acquire(1, Time::from_millis(119)));
        assert!(limiter.try_acquire(7, Time::from_millis(120)));
    }

    #[test]
    fn sliding_expired_permit_cannot_refund_new_quota_after_clock_rewind() {
        let limiter = sliding(1);
        let old = limiter.acquire_permit(1, Time::from_millis(20)).unwrap();
        assert!(limiter.try_acquire(1, Time::from_millis(120)));
        assert!(!limiter.try_acquire(1, Time::from_millis(20)));
        drop(old);
        assert!(!limiter.try_acquire(1, Time::from_millis(20)));
        assert_eq!(limiter.window.read().cost, 1);
        assert_eq!(
            limiter.retry_after(1, Time::from_millis(20)),
            Duration::from_millis(200)
        );
        assert_eq!(limiter.retry_after(0, Time::ZERO), Duration::ZERO);
        assert!(!limiter.try_acquire(1, Time::from_millis(219)));
        assert!(limiter.try_acquire(1, Time::from_millis(220)));

        limiter.reset();
        assert_eq!(limiter.retry_after(1, Time::ZERO), Duration::ZERO);
        assert!(limiter.try_acquire(1, Time::ZERO));
    }

    #[test]
    fn sliding_permits_preserve_millisecond_admission_resolution() {
        let limiter = SlidingWindowRateLimiter::new(RateLimitPolicy {
            rate: 1,
            period: Duration::from_micros(1_100),
            ..Default::default()
        });
        let old = limiter
            .acquire_permit(1, Time::from_nanos(999_999))
            .unwrap();
        assert!(!limiter.try_acquire(1, Time::from_nanos(1_999_999)));
        assert_eq!(
            limiter.retry_after(1, Time::from_nanos(1_999_999)),
            Duration::from_nanos(1)
        );
        assert!(limiter.try_acquire(1, Time::from_millis(2)));
        drop(old);
        assert!(!limiter.try_acquire(1, Time::from_millis(2)));
    }

    #[test]
    fn sliding_reset_and_generation_exhaustion_never_alias_old_permits() {
        let limiter = sliding(1);
        let before_reset = limiter.acquire_permit(1, Time::ZERO).unwrap();
        limiter.reset();
        assert!(limiter.try_acquire(1, Time::ZERO));
        drop(before_reset);
        assert!(!limiter.try_acquire(1, Time::ZERO));

        limiter.reset();
        limiter.window.write().generation = Some(u64::MAX);
        let last = limiter.acquire_permit(1, Time::ZERO).unwrap();
        limiter.reset();
        assert!(limiter.try_acquire(1, Time::ZERO));
        drop(last);
        assert!(!limiter.try_acquire(1, Time::ZERO));
        limiter.reset();
        let terminal = limiter.acquire_permit(1, Time::ZERO).unwrap();
        drop(terminal);
        assert!(!limiter.try_acquire(1, Time::ZERO));
        assert!(limiter.try_acquire(1, Time::from_millis(100)));
    }

    #[test]
    fn sliding_cancelled_reservations_leave_no_tombstone_log() {
        let limiter = sliding(3);
        let first = limiter.acquire_permit(1, Time::ZERO).unwrap();
        let mut moving = limiter.acquire_permit(1, Time::ZERO).unwrap();
        for time in 1..80 {
            let next = limiter.acquire_permit(1, Time::from_millis(time)).unwrap();
            drop(moving);
            moving = next;
            assert_eq!(limiter.window.read().entries.len(), 2);
            assert_eq!(limiter.window.read().cost, 2);
        }
        drop(moving);
        drop(first);
        assert!(limiter.window.read().entries.is_empty());
        assert_eq!(limiter.window.read().cost, 0);
    }
}

mod fixed_window_tests {
    use super::*;

    fn fixed(rate: u32, period: Duration) -> FixedWindowRateLimiter {
        FixedWindowRateLimiter::new(RateLimitPolicy {
            rate,
            period,
            burst: 0,
            algorithm: RateLimitAlgorithm::FixedWindow,
            ..Default::default()
        })
    }

    #[test]
    fn fixed_wait_metrics_accumulate_concurrently_and_saturate() {
        let limiter = fixed(1, Duration::from_secs(1));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let limiter = &limiter;
                scope.spawn(move || {
                    for _ in 0..1_000 {
                        limiter.record_wait(Duration::from_millis(2));
                    }
                });
            }
        });
        assert_eq!(
            limiter.metrics().total_wait_time,
            Duration::from_millis(16_000)
        );
        assert_eq!(limiter.metrics().max_wait_time, Duration::from_millis(2));

        limiter
            .total_wait_time_ms
            .store(u64::MAX - 1, Ordering::Relaxed);
        limiter.record_wait(Duration::from_millis(2));
        limiter.record_wait(Duration::from_millis(1));
        assert_eq!(
            limiter.metrics().total_wait_time,
            Duration::from_millis(u64::MAX)
        );
        assert_eq!(limiter.metrics().max_wait_time, Duration::from_millis(2));
    }

    #[test]
    fn fixed_window_weighted_quota_resets_only_at_aligned_boundaries() {
        let limiter = fixed(5, Duration::from_millis(100));
        assert!(limiter.try_acquire(3, Time::from_millis(37)));
        assert!(limiter.try_acquire(2, Time::from_millis(99)));
        assert!(!limiter.try_acquire(1, Time::from_nanos(99_999_999)));
        assert_eq!(
            limiter.retry_after(1, Time::from_nanos(99_500_000)),
            Duration::from_micros(500)
        );
        assert!(limiter.try_acquire(5, Time::from_millis(100)));
        assert!(!limiter.try_acquire(1, Time::from_millis(199)));
        assert!(limiter.try_acquire(5, Time::from_millis(500)));
        assert_eq!(limiter.available_tokens(), 0);
        assert_eq!(limiter.metrics().total_allowed, 4);
        assert_eq!(limiter.metrics().total_rejected, 2);
    }

    #[test]
    fn fixed_window_backwards_time_cannot_reopen_old_quota() {
        let limiter = fixed(2, Duration::from_millis(100));
        assert!(limiter.try_acquire(2, Time::from_millis(150)));
        assert!(!limiter.try_acquire(1, Time::ZERO));
        assert_eq!(
            limiter.retry_after(1, Time::from_millis(50)),
            Duration::from_millis(150)
        );
        assert!(limiter.try_acquire(2, Time::from_millis(200)));
        assert!(!limiter.try_acquire(1, Time::from_millis(100)));
        assert_eq!(limiter.available_tokens(), 0);
    }

    #[test]
    fn fixed_window_rounds_fractional_periods_up() {
        for (period, boundary) in [
            (Duration::from_micros(100), 1),
            (Duration::from_micros(1_900), 2),
        ] {
            let limiter = fixed(1, period);
            assert!(limiter.try_acquire(1, Time::ZERO));
            assert!(!limiter.try_acquire(1, Time::from_nanos(boundary * 1_000_000 - 1)));
            assert!(limiter.try_acquire(1, Time::from_millis(boundary)));
        }
    }

    #[test]
    fn fixed_window_zero_period_and_impossible_costs_fail_closed() {
        let limiter = fixed(3, Duration::ZERO);
        assert!(limiter.try_acquire(3, Time::ZERO));
        assert!(!limiter.try_acquire(1, Time::MAX));
        assert_eq!(limiter.retry_after(1, Time::MAX), Duration::MAX);
        assert!(limiter.try_acquire(0, Time::MAX));
        limiter.reset();
        assert_eq!(limiter.available_tokens(), 3);
        assert_eq!(limiter.retry_after(4, Time::MAX), Duration::MAX);
        assert!(!limiter.try_acquire(4, Time::MAX));
        assert_eq!(limiter.available_tokens(), 3);

        let empty = fixed(0, Duration::from_millis(1));
        assert!(empty.try_acquire(0, Time::MAX));
        assert!(!empty.try_acquire(1, Time::MAX));
        assert_eq!(empty.retry_after(1, Time::ZERO), Duration::MAX);
    }

    #[test]
    fn fixed_window_refunds_only_the_original_generation() {
        let limiter = fixed(5, Duration::from_millis(100));
        let current = limiter.acquire_permit(3, Time::ZERO).unwrap();
        assert_eq!(limiter.available_tokens(), 2);
        drop(current);
        assert_eq!(limiter.available_tokens(), 5);

        let old = limiter.acquire_permit(5, Time::ZERO).unwrap();
        assert!(limiter.try_acquire(5, Time::from_millis(100)));
        drop(old);
        assert_eq!(limiter.available_tokens(), 0);

        let before_reset = limiter.acquire_permit(5, Time::from_millis(200)).unwrap();
        limiter.reset();
        assert!(limiter.try_acquire(5, Time::from_millis(200)));
        drop(before_reset);
        assert_eq!(limiter.available_tokens(), 0);
        assert!(!limiter.try_acquire(1, Time::ZERO));
    }

    #[test]
    fn fixed_window_commit_and_unwind_keep_quota_consistent() {
        let limiter = fixed(2, Duration::from_secs(1));
        limiter.acquire_permit(1, Time::ZERO).unwrap().commit();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _permit = limiter.acquire_permit(1, Time::ZERO).unwrap();
            assert_eq!(limiter.available_tokens(), 0);
            panic!("protected operation failed");
        }));
        assert!(result.is_err());
        assert_eq!(limiter.available_tokens(), 1);
        assert_eq!(limiter.metrics().total_allowed, 2);
    }

    #[test]
    fn fixed_window_extreme_arithmetic_never_wraps_into_credit() {
        let limiter = fixed(u32::MAX, Duration::MAX);
        assert!(limiter.try_acquire(u32::MAX - 1, Time::ZERO));
        assert!(!limiter.try_acquire(2, Time::ZERO));
        assert!(limiter.try_acquire(1, Time::MAX));
        assert_eq!(limiter.retry_after(1, Time::MAX), Duration::MAX);

        let terminal = fixed(1, Duration::from_millis(1));
        assert!(terminal.try_acquire(1, Time::MAX));
        for _ in 0..3 {
            assert!(!terminal.try_acquire(1, Time::MAX));
            assert_eq!(terminal.retry_after(1, Time::MAX), Duration::MAX);
        }
    }

    #[test]
    fn fixed_window_generation_exhaustion_never_aliases_old_permits() {
        let limiter = fixed(2, Duration::ZERO);
        limiter.state.lock().generation = Some(u64::MAX);
        let old = limiter.acquire_permit(2, Time::ZERO).unwrap();
        limiter.reset();
        assert!(limiter.try_acquire(2, Time::ZERO));
        drop(old);
        assert_eq!(limiter.available_tokens(), 0);
        limiter.reset();
        let exhausted = limiter.acquire_permit(2, Time::ZERO).unwrap();
        drop(exhausted);
        assert_eq!(limiter.available_tokens(), 0);
    }

    #[test]
    fn fixed_window_default_cost_and_policy_are_explicit() {
        let limiter = FixedWindowRateLimiter::new(RateLimitPolicy {
            name: "fixed-api".into(),
            rate: 4,
            burst: 0,
            default_cost: 3,
            algorithm: RateLimitAlgorithm::TokenBucket,
            ..Default::default()
        });
        assert_eq!(limiter.name(), "fixed-api");
        assert_eq!(limiter.policy().default_cost, 3);
        assert!(limiter.try_acquire_default(Time::ZERO));
        assert!(!limiter.try_acquire_default(Time::ZERO));
        assert_eq!(limiter.metrics().available_tokens, 1);
        assert!(format!("{limiter:?}").contains("fixed-api"));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn fixed_window_concurrent_admission_never_oversubscribes() {
        let limiter = Arc::new(fixed(23, Duration::from_secs(1)));
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let limiter = Arc::clone(&limiter);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    (0..20)
                        .filter(|_| limiter.try_acquire(1, Time::ZERO))
                        .count()
                })
            })
            .collect();
        let admitted: usize = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .sum();
        assert_eq!(admitted, 23);
        assert_eq!(limiter.available_tokens(), 0);
        assert_eq!(limiter.metrics().total_allowed, 23);
        assert_eq!(limiter.metrics().total_rejected, 137);
    }
}

mod configured_tests {
    use super::*;

    #[test]
    fn configured_builder_runs_distinct_algorithm_boundaries() {
        let build = |algorithm| {
            RateLimitPolicyBuilder::new()
                .name("configured-api")
                .rate(2)
                .burst(2)
                .default_cost(2)
                .period(Duration::from_millis(100))
                .algorithm(algorithm)
                .build_configured()
        };
        let token = build(RateLimitAlgorithm::TokenBucket);
        let fixed = build(RateLimitAlgorithm::FixedWindow);
        let sliding = build(RateLimitAlgorithm::SlidingWindowLog {
            window_size: Duration::from_millis(250),
        });
        for limiter in [&token, &fixed, &sliding] {
            assert_eq!(limiter.name(), "configured-api");
            assert!(limiter.try_acquire_default(Time::from_millis(90)));
        }

        assert!(fixed.try_acquire_default(Time::from_millis(100)));
        assert!(!token.try_acquire(1, Time::from_millis(100)));
        assert!(!sliding.try_acquire(1, Time::from_millis(100)));
        assert!(token.try_acquire(1, Time::from_millis(140)));
        assert!(!sliding.try_acquire_default(Time::from_millis(339)));
        assert_eq!(
            sliding.retry_after_default(Time::from_millis(339)),
            Duration::from_millis(1)
        );
        assert!(sliding.try_acquire_default(Time::from_millis(340)));
        assert_eq!(sliding.policy().period, Duration::from_millis(250));
        assert_eq!(sliding.metrics().total_allowed, 2);
        assert_eq!(sliding.metrics().total_rejected, 2);
    }

    #[test]
    fn configured_selection_preserves_legacy_constructor_contracts() {
        let policy = RateLimitPolicy {
            rate: 2,
            burst: 0,
            period: Duration::from_millis(100),
            algorithm: RateLimitAlgorithm::FixedWindow,
            ..Default::default()
        };
        let legacy = RateLimiter::new(policy.clone());
        let configured = ConfiguredRateLimiter::new(policy);
        assert!(!legacy.try_acquire(1, Time::ZERO));
        assert!(configured.try_acquire(2, Time::ZERO));

        let policy = RateLimitPolicy {
            rate: 1,
            period: Duration::from_millis(100),
            algorithm: RateLimitAlgorithm::SlidingWindowLog {
                window_size: Duration::from_millis(250),
            },
            ..Default::default()
        };
        let explicit = SlidingWindowRateLimiter::new(policy.clone());
        let configured = ConfiguredRateLimiter::new(policy);
        assert!(explicit.try_acquire(1, Time::ZERO));
        assert!(configured.try_acquire(1, Time::ZERO));
        assert!(explicit.try_acquire(1, Time::from_millis(100)));
        assert!(!configured.try_acquire(1, Time::from_millis(100)));
    }

    #[test]
    fn configured_permits_refund_commit_and_preserve_reset_ownership() {
        for algorithm in [
            RateLimitAlgorithm::TokenBucket,
            RateLimitAlgorithm::FixedWindow,
            RateLimitAlgorithm::SlidingWindowLog {
                window_size: Duration::ZERO,
            },
        ] {
            let limiter = ConfiguredRateLimiter::new(RateLimitPolicy {
                rate: 2,
                burst: 2,
                period: Duration::ZERO,
                algorithm,
                ..Default::default()
            });
            let held = limiter.acquire_permit(2, Time::ZERO).unwrap();
            assert!(!limiter.try_acquire(1, Time::ZERO));
            drop(held);
            let old = limiter.acquire_permit(2, Time::ZERO).unwrap();
            limiter.reset();
            limiter.acquire_permit(2, Time::ZERO).unwrap().commit();
            drop(old);
            assert!(!limiter.try_acquire(1, Time::MAX));
            assert_eq!(limiter.retry_after(1, Time::MAX), Duration::MAX);
            assert_eq!(limiter.metrics().total_allowed, 3);
            assert_eq!(limiter.metrics().total_rejected, 2);
        }
    }
}

// br-asupersync-y6naky / GitHub #118 / RTM.03. Fixed virtual timestamps and barrier-controlled threads;
// no random seed or wall-clock sleeps are needed for these registry contracts.
mod registry_policy_tests {
    use super::*;

    pub(super) fn algorithms(window: Duration) -> [RateLimitAlgorithm; 3] {
        [
            RateLimitAlgorithm::TokenBucket,
            RateLimitAlgorithm::FixedWindow,
            RateLimitAlgorithm::SlidingWindowLog {
                window_size: window,
            },
        ]
    }

    pub(super) fn stalled_policy(algorithm: RateLimitAlgorithm) -> RateLimitPolicy {
        RateLimitPolicy {
            name: "source-policy-name".into(),
            rate: 3,
            burst: 3,
            period: Duration::ZERO,
            algorithm,
            ..Default::default()
        }
    }

    pub(super) fn assert_metrics_match(actual: &RateLimitMetrics, expected: &RateLimitMetrics) {
        assert_eq!(actual.available_tokens, expected.available_tokens);
        assert_eq!(actual.total_allowed, expected.total_allowed);
        assert_eq!(actual.total_rejected, expected.total_rejected);
        assert_eq!(actual.total_waited, expected.total_waited);
        assert_eq!(actual.total_wait_time, expected.total_wait_time);
        assert_eq!(actual.avg_wait_time, expected.avg_wait_time);
        assert_eq!(actual.max_wait_time, expected.max_wait_time);
        assert_eq!(actual.current_rate, expected.current_rate);
        assert_eq!(actual.next_token_available, expected.next_token_available);
    }

    #[test]
    fn registry_both_creation_paths_match_configured_weighted_boundaries() {
        let cases = [
            (
                RateLimitAlgorithm::TokenBucket,
                [true, false, true, false, true, false],
                Duration::from_millis(99),
            ),
            (
                RateLimitAlgorithm::FixedWindow,
                [true, true, false, true, true, false],
                Duration::from_millis(60),
            ),
            (
                RateLimitAlgorithm::SlidingWindowLog {
                    window_size: Duration::from_millis(250),
                },
                [true, false, false, false, false, true],
                Duration::from_millis(250),
            ),
        ];
        for (algorithm, expected, final_retry) in cases {
            for explicit in [false, true] {
                let policy = RateLimitPolicy {
                    name: "ignored-source-name".into(),
                    rate: 3,
                    burst: 3,
                    period: Duration::from_millis(100),
                    default_cost: 3,
                    wait_strategy: WaitStrategy::Reject,
                    algorithm: algorithm.clone(),
                };
                let registry = RateLimiterRegistry::new(if explicit {
                    RateLimitPolicy::default()
                } else {
                    policy.clone()
                });
                // Preserve the established public return type.
                let named: Arc<RateLimiter> = if explicit {
                    registry.get_or_create_with("api", policy.clone())
                } else {
                    registry.get_or_create("api")
                };
                let direct = ConfiguredRateLimiter::new(RateLimitPolicy {
                    name: "api".into(),
                    ..policy
                });
                assert_eq!(named.policy(), direct.policy());
                assert_eq!(named.name(), "api");
                assert_eq!(named.capacity(), 3);
                assert_eq!(named.capacity(), direct.capacity());

                for (millis, admitted) in [90, 100, 190, 200, 339, 340].into_iter().zip(expected) {
                    let now = Time::from_millis(millis);
                    assert_eq!(
                        named.try_acquire_default(now),
                        admitted,
                        "named {algorithm:?}, explicit={explicit}, at={millis}"
                    );
                    assert_eq!(
                        direct.try_acquire_default(now),
                        admitted,
                        "direct {algorithm:?}, at={millis}"
                    );
                    assert_metrics_match(&named.metrics(), &direct.metrics());
                }
                let now = Time::from_millis(340);
                assert_eq!(named.retry_after_default(now), final_retry);
                assert_eq!(direct.retry_after_default(now), final_retry);
                let allowed = expected.into_iter().filter(|admitted| *admitted).count() as u64;
                assert_eq!(named.metrics().total_allowed, allowed);
                assert_eq!(named.metrics().total_rejected, 6 - allowed);
                assert_eq!(named.metrics().total_waited, 0);

                // Zero cost and impossible weighted work must use the same
                // admission and rejection accounting as the selected backend.
                assert!(named.try_acquire(0, now));
                assert!(direct.try_acquire(0, now));
                assert!(!named.try_acquire(4, now));
                assert!(!direct.try_acquire(4, now));
                assert_eq!(named.retry_after(4, now), Duration::MAX);
                assert_metrics_match(&named.metrics(), &direct.metrics());
                assert_metrics_match(&registry.all_metrics()["api"], &direct.metrics());
            }
        }
    }

    #[test]
    fn registry_expired_permit_refunds_follow_the_selected_algorithm() {
        for algorithm in algorithms(Duration::from_millis(250)) {
            let token_bucket = matches!(algorithm, RateLimitAlgorithm::TokenBucket);
            let policy = RateLimitPolicy {
                period: Duration::from_millis(100),
                ..stalled_policy(algorithm)
            };
            let registry = RateLimiterRegistry::new(policy.clone());
            let named = registry.get_or_create("expiry");
            let direct = ConfiguredRateLimiter::new(policy);
            let old_named = named.acquire_permit(3, Time::from_millis(90)).unwrap();
            let old_direct = direct.acquire_permit(3, Time::from_millis(90)).unwrap();
            let expired = Time::from_millis(340);
            assert!(named.try_acquire(3, expired));
            assert!(direct.try_acquire(3, expired));
            drop(old_named);
            drop(old_direct);
            // Token reservations belong to the reset generation; window
            // reservations additionally expire with their original window.
            assert_eq!(named.try_acquire(1, expired), token_bucket);
            assert_eq!(direct.try_acquire(1, expired), token_bucket);
            assert_metrics_match(&named.metrics(), &direct.metrics());
        }
    }

    #[test]
    fn registry_effective_policies_and_metrics_have_sorted_names() {
        let registry = RateLimiterRegistry::new(RateLimitPolicy::default());
        for (name, algorithm) in [
            ("zeta", RateLimitAlgorithm::FixedWindow),
            (
                "alpha",
                RateLimitAlgorithm::SlidingWindowLog {
                    window_size: Duration::from_millis(250),
                },
            ),
            ("mu", RateLimitAlgorithm::TokenBucket),
        ] {
            let expected_capacity = if matches!(algorithm, RateLimitAlgorithm::TokenBucket) {
                7
            } else {
                3
            };
            let expected_period =
                if matches!(algorithm, RateLimitAlgorithm::SlidingWindowLog { .. }) {
                    Duration::from_millis(250)
                } else {
                    Duration::from_millis(100)
                };
            let limiter = registry.get_or_create_with(
                name,
                RateLimitPolicy {
                    name: "not-the-registry-key".into(),
                    rate: 3,
                    burst: 7,
                    period: Duration::from_millis(100),
                    default_cost: 2,
                    algorithm: algorithm.clone(),
                    ..Default::default()
                },
            );
            assert_eq!(limiter.name(), name);
            assert_eq!(limiter.policy().algorithm, algorithm);
            assert_eq!(limiter.policy().period, expected_period);
            assert_eq!(limiter.policy().burst, 7);
            assert_eq!(limiter.capacity(), expected_capacity);
            assert_eq!(limiter.policy().default_cost, 2);
        }

        let policies = registry.all_policies();
        let metrics = registry.all_metrics();
        assert_eq!(
            policies.keys().map(String::as_str).collect::<Vec<_>>(),
            ["alpha", "mu", "zeta"]
        );
        assert_eq!(
            metrics.keys().map(String::as_str).collect::<Vec<_>>(),
            ["alpha", "mu", "zeta"]
        );
        for (name, policy) in policies {
            assert_eq!(policy.name, name);
            assert_eq!(&policy, registry.get_or_create(&name).policy());
        }
    }

    #[test]
    fn registry_checked_conflicts_preserve_policy_queue_and_budget_ownership() {
        for algorithm in algorithms(Duration::ZERO) {
            let registry = RateLimiterRegistry::new(RateLimitPolicy::default());
            let policy = stalled_policy(algorithm);
            let limiter = registry.get_or_create_with("shared", policy.clone());
            let held = limiter.acquire_permit(3, Time::ZERO).unwrap();
            let queued = limiter.acquire_queued_bounded(1, Time::ZERO, 1).unwrap();
            let before = limiter.metrics();

            let mut equivalent = policy.clone();
            equivalent.name = "another-source-name".into();
            if matches!(
                equivalent.algorithm,
                RateLimitAlgorithm::SlidingWindowLog { .. }
            ) {
                // Configured sliding windows use window_size, not period.
                equivalent.period = Duration::from_secs(99);
            }
            let same = registry
                .try_get_or_create_with("shared", equivalent)
                .unwrap();
            assert!(Arc::ptr_eq(&limiter, &same));

            let mut conflicts = Vec::new();
            let mut changed = policy.clone();
            changed.rate += 1;
            conflicts.push(changed);
            let mut changed = policy.clone();
            changed.burst += 1;
            conflicts.push(changed);
            let mut changed = policy.clone();
            changed.default_cost += 1;
            conflicts.push(changed);
            let mut changed = policy.clone();
            changed.wait_strategy = WaitStrategy::Reject;
            conflicts.push(changed);
            let mut changed = policy.clone();
            changed.period = Duration::from_millis(1);
            if matches!(
                changed.algorithm,
                RateLimitAlgorithm::SlidingWindowLog { .. }
            ) {
                changed.algorithm = RateLimitAlgorithm::SlidingWindowLog {
                    window_size: Duration::from_millis(1),
                };
            }
            conflicts.push(changed);
            let mut changed = policy.clone();
            changed.algorithm = if matches!(changed.algorithm, RateLimitAlgorithm::TokenBucket) {
                RateLimitAlgorithm::FixedWindow
            } else {
                RateLimitAlgorithm::TokenBucket
            };
            conflicts.push(changed);

            for requested in conflicts {
                let conflict = registry
                    .try_get_or_create_with("shared", requested.clone())
                    .unwrap_err();
                assert!(conflict.to_string().starts_with("[ASUP-E901]"));
                assert_eq!(conflict.existing.as_ref(), limiter.policy());
                assert_eq!(conflict.existing.name, "shared");
                assert_eq!(conflict.requested.name, "shared");
                assert_ne!(conflict.existing, conflict.requested);
                assert!(Arc::ptr_eq(&limiter, &registry.get_or_create("shared")));
                assert_eq!(limiter.queued_count(), 1);
                assert_eq!(limiter.available_tokens(), 0);
                assert_metrics_match(&limiter.metrics(), &before);

                // The infallible API retains its documented lookup semantics:
                // the first registration wins, with no hidden reconfiguration.
                let old_api = registry.get_or_create_with("shared", requested);
                assert!(Arc::ptr_eq(&limiter, &old_api));
                assert_eq!(old_api.policy(), limiter.policy());
            }
            drop(queued);
            assert_eq!(limiter.queued_count(), 0);
            drop(held);
            assert!(limiter.try_acquire(3, Time::ZERO));
            assert!(!limiter.try_acquire(1, Time::ZERO));
        }
    }

    #[test]
    fn registry_removal_recreation_cannot_transfer_refunds_or_waiters() {
        for algorithm in algorithms(Duration::ZERO) {
            let registry = RateLimiterRegistry::new(stalled_policy(algorithm));
            let old = registry.get_or_create("shared");
            let held = old.acquire_permit(3, Time::ZERO).unwrap();
            let mut waiting = old.acquire_queued_bounded(1, Time::ZERO, 1).unwrap();
            let removed = registry.remove("shared").unwrap();
            assert!(Arc::ptr_eq(&old, &removed));
            assert!(registry.all_metrics().is_empty());
            assert!(registry.all_policies().is_empty());

            let fresh = registry
                .try_get_or_create_with("shared", stalled_policy(RateLimitAlgorithm::FixedWindow))
                .unwrap();
            assert!(!Arc::ptr_eq(&old, &fresh));
            assert!(fresh.try_acquire(3, Time::ZERO));
            assert_eq!(fresh.queued_count(), 0);
            drop(held);
            waiting
                .poll_claim(Time::ZERO)
                .unwrap()
                .expect("the old waiter retains the old budget")
                .commit();
            drop(waiting);
            assert_eq!(old.queued_count(), 0);
            assert_eq!(old.available_tokens(), 2);
            assert_eq!(fresh.available_tokens(), 0);
            assert!(!fresh.try_acquire(1, Time::ZERO));
            assert_eq!(registry.all_metrics()["shared"].total_allowed, 1);
            assert!(Arc::ptr_eq(&fresh, &registry.remove("shared").unwrap()));
            assert!(registry.remove("shared").is_none());
        }
    }

    #[test]
    fn registry_reset_invalidates_old_queue_and_refund_generations() {
        for algorithm in algorithms(Duration::ZERO) {
            let registry = RateLimiterRegistry::new(stalled_policy(algorithm));
            let limiter = registry.get_or_create("reset");
            let old = limiter.acquire_permit(3, Time::ZERO).unwrap();
            let mut pending = limiter.acquire_queued_bounded(1, Time::ZERO, 1).unwrap();
            limiter.reset();
            assert_eq!(limiter.queued_count(), 0);
            assert!(limiter.try_acquire(3, Time::ZERO));
            assert!(matches!(
                pending.poll_claim(Time::ZERO),
                Err(RateLimitError::Cancelled)
            ));
            drop(pending);
            drop(old);
            assert_eq!(limiter.available_tokens(), 0);
            assert!(!limiter.try_acquire(1, Time::ZERO));
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn registry_concurrent_lookup_shares_one_admission_budget() {
        for algorithm in algorithms(Duration::ZERO) {
            for explicit in [false, true] {
                let policy = stalled_policy(algorithm.clone());
                let registry = Arc::new(RateLimiterRegistry::new(policy.clone()));
                let barrier = Arc::new(std::sync::Barrier::new(8));
                let workers: Vec<_> = (0..8)
                    .map(|_| {
                        let registry = Arc::clone(&registry);
                        let barrier = Arc::clone(&barrier);
                        let policy = policy.clone();
                        std::thread::spawn(move || {
                            barrier.wait();
                            let limiter = if explicit {
                                registry.get_or_create_with("shared", policy)
                            } else {
                                registry.get_or_create("shared")
                            };
                            let admitted = limiter.try_acquire(1, Time::ZERO);
                            (limiter, admitted)
                        })
                    })
                    .collect();
                let results: Vec<_> = workers
                    .into_iter()
                    .map(|worker| worker.join().unwrap())
                    .collect();
                assert_eq!(results.iter().filter(|(_, admitted)| *admitted).count(), 3);
                for (limiter, _) in &results {
                    assert!(Arc::ptr_eq(&results[0].0, limiter));
                }
                assert_eq!(registry.all_metrics().len(), 1);
                assert_eq!(results[0].0.metrics().total_allowed, 3);
                assert_eq!(results[0].0.metrics().total_rejected, 5);
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn registry_concurrent_conflicting_registration_selects_one_policy() {
        let registry = Arc::new(RateLimiterRegistry::new(RateLimitPolicy::default()));
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let workers: Vec<_> = (0..8)
            .map(|index| {
                let registry = Arc::clone(&registry);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    let policy = stalled_policy(if index % 2 == 0 {
                        RateLimitAlgorithm::FixedWindow
                    } else {
                        RateLimitAlgorithm::SlidingWindowLog {
                            window_size: Duration::ZERO,
                        }
                    });
                    barrier.wait();
                    registry.try_get_or_create_with("shared", policy)
                })
            })
            .collect();
        let results: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 4);
        assert_eq!(results.iter().filter(|result| result.is_err()).count(), 4);
        let winner = registry.get_or_create("shared");
        for result in results {
            match result {
                Ok(limiter) => assert!(Arc::ptr_eq(&winner, &limiter)),
                Err(conflict) => {
                    assert_eq!(conflict.existing.as_ref(), winner.policy());
                    assert_ne!(conflict.existing.algorithm, conflict.requested.algorithm);
                }
            }
        }
        assert!(winner.try_acquire(3, Time::ZERO));
        assert!(!winner.try_acquire(1, Time::ZERO));
        assert_eq!(registry.all_metrics().len(), 1);
    }

    #[test]
    fn registry_raw_and_owned_queue_paths_share_weighted_fifo() {
        for algorithm in algorithms(Duration::ZERO) {
            let registry = RateLimiterRegistry::new(stalled_policy(algorithm));
            let limiter = registry.get_or_create("shared");
            let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
            let head = limiter.enqueue(3, Time::ZERO).unwrap();
            assert_ne!(head, IMMEDIATE_ACQUIRE_SENTINEL);
            let mut follower = limiter.acquire_queued_bounded(1, Time::ZERO, 2).unwrap();
            assert!(!limiter.try_acquire(1, Time::ZERO));
            assert_eq!(limiter.queued_count(), 2);
            drop(held);
            assert_eq!(limiter.process_queue(Time::ZERO), Some(head));
            assert_eq!(limiter.process_queue(Time::ZERO), None);
            assert!(follower.poll_claim(Time::ZERO).unwrap().is_none());
            assert!(matches!(
                limiter.acquire_queued_bounded(1, Time::ZERO, 2),
                Err(RateLimitError::RateLimitExceeded)
            ));
            limiter.cancel_entry(head, Time::ZERO);
            follower
                .poll_claim(Time::ZERO)
                .unwrap()
                .expect("cancelling the raw grant refunds the same queue")
                .commit();
            assert!(matches!(
                follower.poll_claim(Time::ZERO),
                Err(RateLimitError::Cancelled)
            ));
            drop(follower);
            assert_eq!(limiter.queued_count(), 0);
            assert_eq!(limiter.available_tokens(), 2);
            assert!(matches!(
                limiter.check_entry(head, Time::ZERO),
                Err(RateLimitError::Cancelled)
            ));
            let immediate = limiter.enqueue(2, Time::ZERO).unwrap();
            assert_eq!(immediate, IMMEDIATE_ACQUIRE_SENTINEL);
            assert_eq!(limiter.check_entry(immediate, Time::ZERO), Ok(true));
            assert_eq!(limiter.available_tokens(), 0);
        }
    }

    #[test]
    fn registry_window_queue_ids_cannot_alias_the_raw_immediate_sentinel() {
        for algorithm in [
            RateLimitAlgorithm::FixedWindow,
            RateLimitAlgorithm::SlidingWindowLog {
                window_size: Duration::ZERO,
            },
        ] {
            let registry = RateLimiterRegistry::new(stalled_policy(algorithm));
            let limiter = registry.get_or_create("ids");
            assert!(limiter.try_acquire(3, Time::ZERO));
            match limiter.window.as_deref().unwrap() {
                RegistryWindowLimiter::SlidingWindow(window) => {
                    window.window.write().next_id = Some(u64::MAX - 1);
                }
                RegistryWindowLimiter::FixedWindow(window) => {
                    window.state.lock().next_id = Some(u64::MAX - 1);
                }
            }
            let last = limiter.enqueue(1, Time::ZERO).unwrap();
            assert_eq!(last, u64::MAX - 1);
            assert_eq!(limiter.check_entry(last, Time::ZERO), Ok(false));
            assert!(matches!(
                limiter.enqueue(1, Time::ZERO),
                Err(RateLimitError::QueueIdExhausted)
            ));
            assert_eq!(limiter.queued_count(), 1);
            limiter.cancel_entry(last, Time::ZERO);
            limiter.reset();
            assert!(limiter.try_acquire(3, Time::ZERO));
            assert!(matches!(
                limiter.acquire_queued(1, Time::ZERO),
                Err(RateLimitError::QueueIdExhausted)
            ));
            assert_eq!(limiter.queued_count(), 0);
        }
    }

    #[test]
    fn registry_varied_cost_sequences_match_configured_for_all_algorithms_and_paths() {
        let sequence = [
            (0_u64, 1_u32),
            (40, 2),
            (90, 1),
            (100, 3),
            (120, 1),
            (150, 1),
            (199, 2),
            (200, 2),
            (250, 1),
            (290, 2),
            (340, 3),
        ];

        let mut traces: std::collections::BTreeMap<&'static str, Vec<bool>> =
            std::collections::BTreeMap::new();

        for (label, algorithm) in [
            ("token_bucket", RateLimitAlgorithm::TokenBucket),
            ("fixed_window", RateLimitAlgorithm::FixedWindow),
            (
                "sliding_250ms",
                RateLimitAlgorithm::SlidingWindowLog {
                    window_size: Duration::from_millis(250),
                },
            ),
            (
                "sliding_100ms",
                RateLimitAlgorithm::SlidingWindowLog {
                    window_size: Duration::from_millis(100),
                },
            ),
        ] {
            let mut algorithm_trace: Option<Vec<bool>> = None;

            for path in ["default", "try_default", "explicit", "try_explicit"] {
                let policy = RateLimitPolicy {
                    name: "source-name-ignored".into(),
                    rate: 3,
                    burst: 3,
                    period: Duration::from_millis(100),
                    default_cost: 1,
                    wait_strategy: WaitStrategy::Reject,
                    algorithm: algorithm.clone(),
                };
                let registry = RateLimiterRegistry::new(match path {
                    "default" | "try_default" => policy.clone(),
                    _ => RateLimitPolicy::default(),
                });
                let named: Arc<RateLimiter> = match path {
                    "default" => registry.get_or_create("workload"),
                    "try_default" => registry.try_get_or_create("workload").unwrap(),
                    "explicit" => registry.get_or_create_with("workload", policy.clone()),
                    "try_explicit" => registry
                        .try_get_or_create_with("workload", policy.clone())
                        .unwrap(),
                    _ => unreachable!(),
                };
                let direct = ConfiguredRateLimiter::new(RateLimitPolicy {
                    name: "workload".into(),
                    ..policy
                });

                assert_eq!(named.policy(), direct.policy());
                assert_eq!(named.capacity(), direct.capacity());
                assert_eq!(named.name(), "workload");

                let mut step_trace = Vec::with_capacity(sequence.len());
                for (millis, cost) in sequence {
                    let now = Time::from_millis(millis);
                    let named_ok = named.try_acquire(cost, now);
                    let direct_ok = direct.try_acquire(cost, now);
                    assert_eq!(
                        named_ok, direct_ok,
                        "mismatch for {label} via {path} at t={millis}ms cost={cost}"
                    );
                    assert_eq!(
                        named.retry_after(cost, now),
                        direct.retry_after(cost, now),
                        "retry_after mismatch for {label} via {path} at t={millis}ms cost={cost}"
                    );
                    assert_metrics_match(&named.metrics(), &direct.metrics());
                    step_trace.push(named_ok);
                }

                assert_metrics_match(&registry.all_metrics()["workload"], &direct.metrics());
                if let Some(prev) = &algorithm_trace {
                    assert_eq!(
                        prev, &step_trace,
                        "creation path {path} diverged for {label}"
                    );
                } else {
                    algorithm_trace = Some(step_trace);
                }
            }

            traces.insert(label, algorithm_trace.unwrap());
        }

        // Fixed-window boundary at t=100ms (index 3) admits cost 3 while token bucket rejects.
        assert!(traces["fixed_window"][3]);
        assert!(!traces["token_bucket"][3]);
        assert_ne!(traces["fixed_window"], traces["token_bucket"]);

        // Sliding window uses its configured 250ms window_size, not the 100ms default period:
        // at t=120ms (index 4), the t=0ms charge has expired for a 100ms window (admitting cost 1)
        // but remains active for a 250ms window (rejecting cost 1).
        assert_ne!(traces["sliding_250ms"], traces["sliding_100ms"]);
        assert!(!traces["sliding_250ms"][4]);
        assert!(traces["sliding_100ms"][4]);
    }

    #[test]
    fn registry_default_policy_and_checked_default_lookup_enforce_ownership() {
        let default_policy = RateLimitPolicy {
            name: "default-raw".into(),
            rate: 3,
            burst: 5,
            period: Duration::from_millis(100),
            default_cost: 1,
            wait_strategy: WaitStrategy::Block,
            algorithm: RateLimitAlgorithm::SlidingWindowLog {
                window_size: Duration::from_millis(250),
            },
        };
        let registry = RateLimiterRegistry::new(default_policy);
        assert_eq!(
            registry.default_policy().algorithm,
            RateLimitAlgorithm::SlidingWindowLog {
                window_size: Duration::from_millis(250),
            }
        );
        assert_eq!(registry.default_policy().period, Duration::from_millis(250));
        assert_eq!(registry.default_policy().burst, 5);
        assert!(registry.get("svc").is_none());

        let custom_policy = stalled_policy(RateLimitAlgorithm::FixedWindow);
        let original = registry.get_or_create_with("svc", custom_policy);
        assert!(Arc::ptr_eq(&original, &registry.get("svc").unwrap()));
        let held = original.acquire_permit(3, Time::ZERO).unwrap();
        let queued = original.acquire_queued_bounded(1, Time::ZERO, 1).unwrap();
        let before = original.metrics();

        let conflict = registry.try_get_or_create("svc").unwrap_err();
        assert!(conflict.to_string().starts_with("[ASUP-E901]"));
        assert_eq!(conflict.existing.as_ref(), original.policy());
        assert_eq!(conflict.requested.name, "svc");
        assert_eq!(conflict.requested.period, Duration::from_millis(250));
        assert_eq!(
            conflict.requested.algorithm,
            RateLimitAlgorithm::SlidingWindowLog {
                window_size: Duration::from_millis(250),
            }
        );
        // Rejected lookup must leave budget ownership, queue, and metrics untouched.
        assert!(Arc::ptr_eq(&original, &registry.get("svc").unwrap()));
        assert_eq!(original.queued_count(), 1);
        assert_eq!(original.available_tokens(), 0);
        assert_metrics_match(&original.metrics(), &before);

        // Fresh name created via try_get_or_create uses the registry default algorithm.
        let fresh = registry.try_get_or_create("fresh").unwrap();
        assert_eq!(fresh.policy().name, "fresh");
        assert_eq!(fresh.policy().period, Duration::from_millis(250));
        assert_eq!(fresh.capacity(), 3);
        assert!(Arc::ptr_eq(
            &fresh,
            &registry.try_get_or_create("fresh").unwrap()
        ));

        // Removal detaches "svc"; recreating via try_get_or_create starts an independent budget.
        let removed = registry.remove("svc").unwrap();
        assert!(Arc::ptr_eq(&original, &removed));
        let recreated = registry.try_get_or_create("svc").unwrap();
        assert!(!Arc::ptr_eq(&original, &recreated));
        assert_eq!(
            recreated.policy().algorithm,
            RateLimitAlgorithm::SlidingWindowLog {
                window_size: Duration::from_millis(250),
            }
        );
        assert!(recreated.try_acquire(3, Time::ZERO));
        assert!(!recreated.try_acquire(1, Time::ZERO));

        drop(queued);
        drop(held);
        assert_eq!(original.available_tokens(), 3);
        assert_eq!(recreated.available_tokens(), 0);
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod async_admission_tests {
    use super::*;
    use crate::cx::ChildRegionSpec;
    use crate::runtime::{RuntimeBuilder, yield_now};
    use crate::time::{TimerDriver, TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, CancelKind, RegionId, TaskId};
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::{Mutex as StdMutex, mpsc};
    use std::task::{Context, Wake, Waker};

    fn native<F, Fut>(workers: usize, scenario: F)
    where
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let runner = std::thread::spawn(move || {
            let builder = if workers == 1 {
                RuntimeBuilder::current_thread()
            } else {
                RuntimeBuilder::multi_thread().worker_threads(workers)
            };
            let runtime = builder.build().unwrap();
            let completed = Arc::new(AtomicBool::new(false));
            let completion = Arc::clone(&completed);
            runtime.block_on(runtime.handle().spawn(async move {
                let cx = Cx::current().expect("admitted rate-limit scenario");
                crate::time::timeout(cx.now(), Duration::from_secs(10), scenario(cx))
                    .await
                    .expect("rate-limit admission scenario watchdog");
                completion.store(true, Ordering::Release);
            }));
            assert!(completed.load(Ordering::Acquire));
            assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
            assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
            done_tx.send(()).unwrap();
        });
        match done_rx.recv_timeout(Duration::from_secs(20)) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                runner.join().expect("native rate-limit admission scenario");
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("native rate-limit admission exceeded watchdog");
            }
        }
    }

    fn stalled(burst: u32) -> RateLimiter {
        RateLimiter::new(RateLimitPolicy {
            rate: 0,
            burst,
            wait_strategy: WaitStrategy::Block,
            ..Default::default()
        })
    }

    fn configured_stalled(algorithm: RateLimitAlgorithm) -> ConfiguredRateLimiter {
        ConfiguredRateLimiter::new(RateLimitPolicy {
            rate: 1,
            burst: 1,
            period: Duration::ZERO,
            algorithm,
            ..Default::default()
        })
    }

    fn configured_waiters(limiter: &ConfiguredRateLimiter) -> usize {
        match &limiter.inner {
            ConfiguredRateLimiterInner::TokenBucket(limiter) => limiter.changed.waiter_count(),
            ConfiguredRateLimiterInner::SlidingWindow(limiter) => limiter.changed.waiter_count(),
            ConfiguredRateLimiterInner::FixedWindow(limiter) => limiter.changed.waiter_count(),
        }
    }

    fn registry_waiters(limiter: &RateLimiter) -> usize {
        match limiter.window.as_deref() {
            None => limiter.changed.waiter_count(),
            Some(RegistryWindowLimiter::SlidingWindow(window)) => window.changed.waiter_count(),
            Some(RegistryWindowLimiter::FixedWindow(window)) => window.changed.waiter_count(),
        }
    }

    #[test]
    fn configured_async_bounds_and_dropped_waiters_hold_for_every_algorithm() {
        for algorithm in [
            RateLimitAlgorithm::TokenBucket,
            RateLimitAlgorithm::FixedWindow,
            RateLimitAlgorithm::SlidingWindowLog {
                window_size: Duration::ZERO,
            },
        ] {
            let (cx, _) = virtual_context(Budget::INFINITE);
            let limiter = configured_stalled(algorithm);
            let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
            let mut task = Context::from_waker(Waker::noop());
            let mut waiting = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
            assert!(waiting.as_mut().poll(&mut task).is_pending());
            assert_eq!(limiter.queued_count(), 1);
            assert_eq!(configured_waiters(&limiter), 1);
            let mut overflow = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
            assert!(matches!(
                overflow.as_mut().poll(&mut task),
                Poll::Ready(Err(RateLimitAcquireError::Admission(
                    RateLimitError::RateLimitExceeded
                )))
            ));
            drop(overflow);
            drop(waiting);
            assert_eq!(limiter.queued_count(), 0);
            assert_eq!(configured_waiters(&limiter), 0);
            drop(held);
            let mut next = Box::pin(limiter.acquire_async_bounded(&cx, 1, 0));
            match next.as_mut().poll(&mut task) {
                Poll::Ready(Ok(permit)) => permit.commit(),
                _ => panic!("refunded quota must admit without queue capacity"),
            }
            drop(next);
            assert!(!limiter.try_acquire(1, Time::ZERO));
        }
    }

    #[test]
    fn configured_native_cancellation_retires_a_parked_owner_for_every_algorithm() {
        for workers in [1, 2] {
            native(workers, |cx| async move {
                for algorithm in [
                    RateLimitAlgorithm::TokenBucket,
                    RateLimitAlgorithm::FixedWindow,
                    RateLimitAlgorithm::SlidingWindowLog {
                        window_size: Duration::ZERO,
                    },
                ] {
                    let limiter = Arc::new(configured_stalled(algorithm));
                    let held = limiter.acquire_permit(1, cx.now()).unwrap();
                    let child_limiter = Arc::clone(&limiter);
                    let mut child = cx
                        .spawn(move |owner| async move {
                            assert!(matches!(
                                child_limiter.acquire_async_bounded(&owner, 1, 1).await,
                                Err(RateLimitAcquireError::Cancelled(reason))
                                    if reason.kind == CancelKind::User
                            ));
                        })
                        .unwrap();
                    while configured_waiters(&limiter) != 1 {
                        yield_now().await;
                    }
                    assert_eq!(limiter.queued_count(), 1);
                    child = std::thread::spawn(move || {
                        child.abort();
                        child
                    })
                    .join()
                    .unwrap();
                    child.join(&cx).await.unwrap();
                    assert_eq!(limiter.queued_count(), 0);
                    assert_eq!(configured_waiters(&limiter), 0);
                    drop(held);
                    assert!(limiter.try_acquire(1, cx.now()));
                    assert_eq!(limiter.metrics().total_waited, 1);
                }
            });
        }
    }

    #[test]
    fn registry_async_fifo_bounds_and_dropped_permits_match_configured() {
        use super::registry_policy_tests::{algorithms, assert_metrics_match, stalled_policy};

        macro_rules! exercise {
            ($limiter:expr) => {{
                let limiter = $limiter;
                let (cx, _) = virtual_context(Budget::INFINITE);
                let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
                let mut task = Context::from_waker(Waker::noop());
                let mut head = Box::pin(limiter.acquire_async_bounded(&cx, 3, 2));
                let mut follower = Box::pin(limiter.acquire_async_bounded(&cx, 1, 2));
                assert!(head.as_mut().poll(&mut task).is_pending());
                assert!(follower.as_mut().poll(&mut task).is_pending());
                assert_eq!(limiter.queued_count(), 2);
                let mut overflow = Box::pin(limiter.acquire_async_bounded(&cx, 1, 2));
                assert!(matches!(
                    overflow.as_mut().poll(&mut task),
                    Poll::Ready(Err(RateLimitAcquireError::Admission(
                        RateLimitError::RateLimitExceeded
                    )))
                ));
                drop(overflow);

                drop(held);
                // FIFO governs admission; Notify broadcasts do not promise
                // callback ordering. Polling the follower drives the head's
                // grant but cannot steal the reserved quota or queue slot.
                assert!(follower.as_mut().poll(&mut task).is_pending());
                assert_eq!(limiter.metrics().total_allowed, 2);
                assert_eq!(limiter.queued_count(), 2);
                drop(head);
                match follower.as_mut().poll(&mut task) {
                    Poll::Ready(Ok(permit)) => permit.commit(),
                    _ => panic!("dropping the unclaimed head must admit its FIFO successor"),
                }
                drop(follower);
                assert_eq!(limiter.queued_count(), 0);

                let reserved = limiter.acquire_permit(2, Time::ZERO).unwrap();
                drop(reserved);
                assert!(limiter.try_acquire(2, Time::ZERO));
                assert!(!limiter.try_acquire(1, Time::ZERO));
                let metrics = limiter.metrics();
                assert_eq!(metrics.total_allowed, 5);
                assert_eq!(metrics.total_rejected, 2);
                assert_eq!(metrics.total_waited, 2);
                assert_eq!(metrics.total_wait_time, Duration::ZERO);
                assert_eq!(metrics.avg_wait_time, Duration::ZERO);
                assert_eq!(metrics.max_wait_time, Duration::ZERO);
                metrics
            }};
        }

        for algorithm in algorithms(Duration::ZERO) {
            for explicit in [false, true] {
                let policy = stalled_policy(algorithm.clone());
                let registry = RateLimiterRegistry::new(policy.clone());
                let named = if explicit {
                    registry.get_or_create_with("fifo", policy.clone())
                } else {
                    registry.get_or_create("fifo")
                };
                let direct = ConfiguredRateLimiter::new(policy);
                let named_metrics = exercise!(named.as_ref());
                let direct_metrics = exercise!(&direct);
                assert_metrics_match(&named_metrics, &direct_metrics);
                assert_eq!(registry_waiters(&named), 0);
                assert_eq!(configured_waiters(&direct), 0);
            }
        }
    }

    #[test]
    fn registry_async_cancel_and_timeout_match_configured_cleanup_and_metrics() {
        use super::registry_policy_tests::{algorithms, assert_metrics_match, stalled_policy};

        macro_rules! exercise {
            ($limiter:expr, $cancel:expr) => {{
                let limiter = $limiter;
                let cancel = $cancel;
                let (cx, clock) = virtual_context(Budget::INFINITE);
                let held = limiter.acquire_permit(3, Time::ZERO).unwrap();
                let mut task = Context::from_waker(Waker::noop());
                let mut waiting = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
                assert!(waiting.as_mut().poll(&mut task).is_pending());
                assert_eq!(limiter.queued_count(), 1);
                let elapsed = Duration::from_millis(if cancel { 5 } else { 10 });
                clock.advance_to(Time::ZERO + elapsed);
                if cancel {
                    cx.cancel_fast(CancelKind::User);
                    assert!(matches!(
                        waiting.as_mut().poll(&mut task),
                        Poll::Ready(Err(RateLimitAcquireError::Cancelled(reason)))
                            if reason.kind == CancelKind::User
                    ));
                } else {
                    assert!(matches!(
                        waiting.as_mut().poll(&mut task),
                        Poll::Ready(Err(RateLimitAcquireError::Admission(
                            RateLimitError::Timeout { waited }
                        ))) if waited == elapsed
                    ));
                }
                drop(waiting);
                assert_eq!(limiter.queued_count(), 0);
                assert_eq!(cx.inner.read().cancel_waker_registrations.len(), 0);
                drop(held);
                assert!(limiter.try_acquire(3, cx.now()));
                assert!(!limiter.try_acquire(1, cx.now()));
                let metrics = limiter.metrics();
                assert_eq!(metrics.total_allowed, 2);
                assert_eq!(metrics.total_rejected, 1);
                assert_eq!(metrics.total_waited, 1);
                assert_eq!(metrics.total_wait_time, elapsed);
                assert_eq!(metrics.avg_wait_time, elapsed);
                assert_eq!(metrics.max_wait_time, elapsed);
                metrics
            }};
        }

        for algorithm in algorithms(Duration::ZERO) {
            for explicit in [false, true] {
                for cancel in [false, true] {
                    let policy = RateLimitPolicy {
                        wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(10)),
                        ..stalled_policy(algorithm.clone())
                    };
                    let registry = RateLimiterRegistry::new(policy.clone());
                    let named = if explicit {
                        registry.get_or_create_with("owner", policy.clone())
                    } else {
                        registry.get_or_create("owner")
                    };
                    let direct = ConfiguredRateLimiter::new(policy);
                    let named_metrics = exercise!(named.as_ref(), cancel);
                    let direct_metrics = exercise!(&direct, cancel);
                    assert_metrics_match(&named_metrics, &direct_metrics);
                    assert_eq!(registry_waiters(&named), 0);
                    assert_eq!(configured_waiters(&direct), 0);
                }
            }
        }
    }

    #[test]
    fn registry_raw_owned_and_async_callers_share_one_queue_bound() {
        use super::registry_policy_tests::{algorithms, stalled_policy};

        for algorithm in algorithms(Duration::ZERO) {
            let registry = RateLimiterRegistry::new(stalled_policy(algorithm));
            let limiter = registry.get_or_create("mixed");
            let (cx, _) = virtual_context(Budget::INFINITE);
            let held = limiter.acquire_permit(3, Time::ZERO).unwrap();
            let raw = limiter.enqueue(1, Time::ZERO).unwrap();
            let mut owned = limiter.acquire_queued_bounded(1, Time::ZERO, 3).unwrap();
            let mut task = Context::from_waker(Waker::noop());
            let mut asynchronous = Box::pin(limiter.acquire_async_bounded(&cx, 1, 3));
            assert!(asynchronous.as_mut().poll(&mut task).is_pending());
            assert_eq!(limiter.queued_count(), 3);
            let mut overflow = Box::pin(limiter.acquire_async_bounded(&cx, 1, 3));
            assert!(matches!(
                overflow.as_mut().poll(&mut task),
                Poll::Ready(Err(RateLimitAcquireError::Admission(
                    RateLimitError::RateLimitExceeded
                )))
            ));
            drop(overflow);
            limiter.cancel_entry(raw, Time::ZERO);
            assert_eq!(limiter.queued_count(), 2);
            drop(held);
            match asynchronous.as_mut().poll(&mut task) {
                Poll::Ready(Ok(permit)) => permit.commit(),
                _ => panic!("the same refund must serve all queue APIs"),
            }
            drop(asynchronous);
            assert_eq!(limiter.queued_count(), 1);
            owned.poll_claim(Time::ZERO).unwrap().unwrap().commit();
            drop(owned);
            assert_eq!(limiter.queued_count(), 0);
            assert_eq!(registry_waiters(&limiter), 0);
            assert!(limiter.try_acquire(1, Time::ZERO));
            assert!(!limiter.try_acquire(1, Time::ZERO));
            assert_eq!(limiter.metrics().total_allowed, 4);
            assert_eq!(limiter.metrics().total_waited, 3);
            assert_eq!(limiter.metrics().total_rejected, 2);
        }
    }

    #[test]
    fn registry_native_cancel_and_refund_wake_parked_named_owners() {
        use super::registry_policy_tests::{algorithms, stalled_policy};

        for workers in [1, 2] {
            native(workers, |cx| async move {
                for algorithm in algorithms(Duration::ZERO) {
                    for explicit in [false, true] {
                        for cancel in [false, true] {
                            let policy = stalled_policy(algorithm.clone());
                            let registry = RateLimiterRegistry::new(policy.clone());
                            let limiter = if explicit {
                                registry.get_or_create_with("parked", policy.clone())
                            } else {
                                registry.get_or_create("parked")
                            };
                            let mut held = Some(limiter.acquire_permit(3, cx.now()).unwrap());
                            let child_limiter = Arc::clone(&limiter);
                            let mut child = cx
                                .spawn(move |owner| async move {
                                    let result =
                                        child_limiter.acquire_async_bounded(&owner, 1, 1).await;
                                    if cancel {
                                        assert!(matches!(
                                            result,
                                            Err(RateLimitAcquireError::Cancelled(reason))
                                                if reason.kind == CancelKind::User
                                        ));
                                    } else {
                                        result.unwrap().commit();
                                    }
                                })
                                .unwrap();
                            while registry_waiters(&limiter) != 1 {
                                yield_now().await;
                            }
                            assert_eq!(limiter.queued_count(), 1);
                            let conflict = registry
                                .try_get_or_create_with(
                                    "parked",
                                    RateLimitPolicy { burst: 4, ..policy },
                                )
                                .unwrap_err();
                            assert_eq!(conflict.existing.as_ref(), limiter.policy());
                            assert_eq!(registry_waiters(&limiter), 1);
                            if cancel {
                                child = std::thread::spawn(move || {
                                    child.abort();
                                    child
                                })
                                .join()
                                .unwrap();
                            } else {
                                std::thread::scope(|scope| {
                                    scope.spawn(|| drop(held.take())).join().unwrap();
                                });
                            }
                            child.join(&cx).await.unwrap();
                            assert_eq!(limiter.queued_count(), 0);
                            assert_eq!(registry_waiters(&limiter), 0);
                            drop(held);
                            assert!(limiter.try_acquire(if cancel { 3 } else { 2 }, cx.now()));
                            assert!(!limiter.try_acquire(1, cx.now()));
                            assert_eq!(limiter.metrics().total_waited, 1);
                            assert_eq!(limiter.metrics().total_allowed, if cancel { 2 } else { 3 });
                            assert_eq!(limiter.metrics().total_rejected, 1);
                        }
                    }
                }
            });
        }
    }

    async fn wait_parked(limiter: &RateLimiter, count: usize) {
        while limiter.changed.waiter_count() < count {
            yield_now().await;
        }
    }

    fn assert_empty(limiter: &RateLimiter, tokens: u32) {
        assert!(limiter.wait_queue.read().is_empty());
        assert_eq!(limiter.pending_queue_count.load(Ordering::Acquire), 0);
        assert_eq!(limiter.changed.waiter_count(), 0);
        assert_eq!(limiter.available_tokens(), tokens);
    }

    fn virtual_context(budget: Budget) -> (Cx, Arc<VirtualClock>) {
        let clock = Arc::new(VirtualClock::new());
        let driver = TimerDriverHandle::new(Arc::new(TimerDriver::with_clock(Arc::clone(&clock))));
        let cx = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(0, 0),
            budget,
            None,
            None,
            None,
            Some(driver),
            None,
        );
        (cx, clock)
    }

    fn virtual_context_with_driver(driver: &TimerDriverHandle, task_index: u32) -> Cx {
        Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(0, task_index),
            Budget::INFINITE,
            None,
            None,
            None,
            Some(driver.clone()),
            None,
        )
    }

    #[test]
    fn registry_combined_cancel_timeout_and_reserved_permit_refund_match_configured() {
        use super::registry_policy_tests::{algorithms, assert_metrics_match, stalled_policy};

        macro_rules! exercise {
            ($limiter:expr) => {{
                let limiter = $limiter;
                let clock = Arc::new(VirtualClock::new());
                let driver =
                    TimerDriverHandle::new(Arc::new(TimerDriver::with_clock(Arc::clone(&clock))));
                let cx1 = virtual_context_with_driver(&driver, 1);
                let cx2 = virtual_context_with_driver(&driver, 2);
                let cx3 = virtual_context_with_driver(&driver, 3);
                let cx4 = virtual_context_with_driver(&driver, 4);
                let mut task = Context::from_waker(Waker::noop());

                // Hold full capacity with two reserved permits (2 + 1 = 3).
                let held_a = limiter.acquire_permit(2, Time::ZERO).unwrap();
                let held_b = limiter.acquire_permit(1, Time::ZERO).unwrap();

                // Park waiter 1 (to be cancelled) and waiter 2 (to time out at t=10ms).
                let mut w1 = Box::pin(limiter.acquire_async_bounded(&cx1, 1, 4));
                let mut w2 = Box::pin(limiter.acquire_async_bounded(&cx2, 2, 4));
                assert!(w1.as_mut().poll(&mut task).is_pending());
                assert!(w2.as_mut().poll(&mut task).is_pending());
                assert_eq!(limiter.queued_count(), 2);

                // t=5ms: cancel waiter 1.
                clock.advance_to(Time::from_millis(5));
                cx1.cancel_fast(CancelKind::User);
                assert!(matches!(
                    w1.as_mut().poll(&mut task),
                    Poll::Ready(Err(RateLimitAcquireError::Cancelled(reason)))
                        if reason.kind == CancelKind::User
                ));
                drop(w1);
                assert_eq!(limiter.queued_count(), 1);
                assert_eq!(cx1.inner.read().cancel_waker_registrations.len(), 0);

                // t=6ms: enqueue FIFO followers w3 (cost 2) then w4 (cost 1), deadline t=16ms.
                clock.advance_to(Time::from_millis(6));
                let mut w3 = Box::pin(limiter.acquire_async_bounded(&cx3, 2, 4));
                let mut w4 = Box::pin(limiter.acquire_async_bounded(&cx4, 1, 4));
                assert!(w3.as_mut().poll(&mut task).is_pending());
                assert!(w4.as_mut().poll(&mut task).is_pending());
                assert_eq!(limiter.queued_count(), 3);

                // t=10ms: waiter 2 times out while w3 and w4 remain queued.
                clock.advance_to(Time::from_millis(10));
                assert!(matches!(
                    w2.as_mut().poll(&mut task),
                    Poll::Ready(Err(RateLimitAcquireError::Admission(
                        RateLimitError::Timeout { waited }
                    ))) if waited == Duration::from_millis(10)
                ));
                drop(w2);
                assert_eq!(limiter.queued_count(), 2);

                // t=12ms: refund 1 unit (drop held_b). w4 (cost 1) MUST NOT jump ahead of w3 (cost 2).
                clock.advance_to(Time::from_millis(12));
                drop(held_b);
                assert!(w4.as_mut().poll(&mut task).is_pending());
                assert!(w3.as_mut().poll(&mut task).is_pending());
                assert_eq!(limiter.queued_count(), 2);

                // t=13ms: refund remaining 2 units (drop held_a). w3 and w4 are admitted in FIFO order.
                clock.advance_to(Time::from_millis(13));
                drop(held_a);
                let mut grant_order = Vec::new();
                match w3.as_mut().poll(&mut task) {
                    Poll::Ready(Ok(permit)) => {
                        grant_order.push("w3");
                        permit.commit();
                    }
                    Poll::Ready(Err(err)) => {
                        panic!("expected w3 grant after refund, got error {err:?}")
                    }
                    Poll::Pending => panic!("expected w3 grant after refund, got Pending"),
                }
                drop(w3);
                assert_eq!(limiter.queued_count(), 1);

                // Claim w4's permit and drop it without committing to verify reserved-permit refund.
                match w4.as_mut().poll(&mut task) {
                    Poll::Ready(Ok(reserved_permit)) => {
                        grant_order.push("w4");
                        drop(reserved_permit);
                    }
                    Poll::Ready(Err(err)) => {
                        panic!("expected w4 grant after w3 claimed, got error {err:?}")
                    }
                    Poll::Pending => panic!("expected w4 grant after w3 claimed, got Pending"),
                }
                drop(w4);
                assert_eq!(grant_order, ["w3", "w4"]);
                assert_eq!(limiter.queued_count(), 0);

                // Dropping w4's uncommitted permit refunded exactly 1 unit.
                assert!(limiter.try_acquire(1, Time::from_millis(13)));
                assert!(!limiter.try_acquire(1, Time::from_millis(13)));

                let metrics = limiter.metrics();
                assert_eq!(metrics.total_allowed, 5);
                assert_eq!(metrics.total_rejected, 1);
                assert_eq!(metrics.total_waited, 4);
                assert_eq!(metrics.total_wait_time, Duration::from_millis(29));
                assert_eq!(metrics.avg_wait_time, Duration::from_millis(7));
                assert_eq!(metrics.max_wait_time, Duration::from_millis(10));
                metrics
            }};
        }

        for algorithm in algorithms(Duration::ZERO) {
            for explicit in [false, true] {
                let policy = RateLimitPolicy {
                    wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(10)),
                    ..stalled_policy(algorithm.clone())
                };
                let registry = RateLimiterRegistry::new(policy.clone());
                let named = if explicit {
                    registry.get_or_create_with("combined", policy.clone())
                } else {
                    registry.get_or_create("combined")
                };
                let direct = ConfiguredRateLimiter::new(policy);

                let named_metrics = exercise!(named.as_ref());
                let direct_metrics = exercise!(&direct);
                assert_metrics_match(&named_metrics, &direct_metrics);
                assert_eq!(registry_waiters(&named), 0);
                assert_eq!(configured_waiters(&direct), 0);
            }
        }
    }

    fn sliding_stalled(rate: u32) -> SlidingWindowRateLimiter {
        SlidingWindowRateLimiter::new(RateLimitPolicy {
            rate,
            period: Duration::ZERO,
            ..Default::default()
        })
    }

    fn assert_sliding_empty(limiter: &SlidingWindowRateLimiter, used: u64) {
        assert_eq!(limiter.queued_count(), 0);
        assert_eq!(limiter.changed.waiter_count(), 0);
        let window = limiter.window.read();
        assert_eq!(window.cost, used);
        assert_eq!(
            window
                .entries
                .iter()
                .map(|entry| u64::from(entry.1))
                .sum::<u64>(),
            used
        );
    }

    #[test]
    fn sliding_async_fifo_retains_grants_in_the_bound_and_drop_refunds_them() {
        let (cx, _) = virtual_context(Budget::INFINITE);
        let limiter = sliding_stalled(3);
        let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
        let mut task = Context::from_waker(Waker::noop());
        let mut head = Box::pin(limiter.acquire_async_bounded(&cx, 3, 2));
        let mut follower = Box::pin(limiter.acquire_async_bounded(&cx, 1, 2));
        assert!(head.as_mut().poll(&mut task).is_pending());
        assert!(follower.as_mut().poll(&mut task).is_pending());
        assert!(
            !limiter.try_acquire(1, Time::ZERO),
            "pending FIFO head cannot be bypassed"
        );

        drop(held);
        assert!(follower.as_mut().poll(&mut task).is_pending());
        assert_eq!(limiter.window.read().cost, 3);
        assert_eq!(
            limiter.queued_count(),
            2,
            "unclaimed grant retains its slot"
        );
        let mut overflow = Box::pin(limiter.acquire_async_bounded(&cx, 1, 2));
        assert!(matches!(
            overflow.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Admission(
                RateLimitError::RateLimitExceeded
            )))
        ));
        drop(overflow);
        drop(head);
        match follower.as_mut().poll(&mut task) {
            Poll::Ready(Ok(permit)) => permit.commit(),
            _ => panic!("dropping an unclaimed grant must admit its FIFO successor"),
        }
        drop(follower);
        assert_sliding_empty(&limiter, 1);
    }

    #[test]
    fn sliding_async_expired_unclaimed_grant_cannot_refund_new_work() {
        let (cx, clock) = virtual_context(Budget::INFINITE);
        let limiter = SlidingWindowRateLimiter::new(RateLimitPolicy {
            rate: 3,
            period: Duration::from_millis(100),
            ..Default::default()
        });
        let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
        let mut task = Context::from_waker(Waker::noop());
        let mut head = Box::pin(limiter.acquire_async_bounded(&cx, 3, 2));
        let mut follower = Box::pin(limiter.acquire_async_bounded(&cx, 1, 2));
        assert!(head.as_mut().poll(&mut task).is_pending());
        assert!(follower.as_mut().poll(&mut task).is_pending());
        assert_eq!(
            limiter.retry_after(1, Time::ZERO),
            Duration::from_millis(200)
        );
        drop(held);
        assert!(follower.as_mut().poll(&mut task).is_pending());

        clock.advance_to(Time::from_millis(100));
        assert!(limiter.try_acquire(2, cx.now()));
        drop(head);
        assert_eq!(limiter.window.read().cost, 3);
        match follower.as_mut().poll(&mut task) {
            Poll::Ready(Ok(permit)) => permit.commit(),
            _ => panic!("rolling expiry must reserve the FIFO successor before synchronous work"),
        }
        drop(follower);
        assert_sliding_empty(&limiter, 3);
    }

    #[test]
    fn sliding_async_timeout_precedes_late_credit_but_equal_boundary_admits() {
        for observed in [100, 101] {
            let (cx, clock) = virtual_context(Budget::INFINITE);
            let limiter = SlidingWindowRateLimiter::new(RateLimitPolicy {
                rate: 1,
                period: Duration::from_millis(100),
                wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(100)),
                ..Default::default()
            });
            assert!(limiter.try_acquire(1, Time::ZERO));
            let mut task = Context::from_waker(Waker::noop());
            let mut waiting = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
            assert!(waiting.as_mut().poll(&mut task).is_pending());
            clock.advance_to(Time::from_millis(observed));
            match waiting.as_mut().poll(&mut task) {
                Poll::Ready(Ok(permit)) if observed == 100 => permit.commit(),
                Poll::Ready(Err(RateLimitAcquireError::Admission(RateLimitError::Timeout {
                    waited,
                }))) if observed == 101 => assert_eq!(waited, Duration::from_millis(101)),
                _ => panic!("unexpected sliding admission at {observed}ms"),
            }
            drop(waiting);
            assert_sliding_empty(&limiter, u64::from(observed == 100));
        }
    }

    #[test]
    fn sliding_async_without_timer_claims_existing_quota_but_never_advances_time() {
        type TimeOnly = crate::cx::cap::CapSet<false, true, false, false, false>;
        let cx = Cx::for_testing().restrict::<TimeOnly>();
        let limiter = sliding_stalled(1);
        let mut task = Context::from_waker(Waker::noop());
        let mut immediate = Box::pin(limiter.acquire_async_bounded(&cx, 1, 0));
        match immediate.as_mut().poll(&mut task) {
            Poll::Ready(Ok(permit)) => permit.commit(),
            _ => panic!("existing quota needs no clock"),
        }
        drop(immediate);
        let mut waiting = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        assert!(matches!(
            waiting.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::TimerUnavailable))
        ));
        drop(waiting);
        let mut impossible = Box::pin(limiter.acquire_async_bounded(&cx, 2, 1));
        assert!(matches!(
            impossible.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Admission(
                RateLimitError::RateLimitExceeded
            )))
        ));
        drop(impossible);
        cx.cancel_fast(CancelKind::User);
        let mut cancelled = Box::pin(limiter.acquire_async_bounded(&cx, 0, 0));
        assert!(matches!(
            cancelled.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Cancelled(reason)))
                if reason.kind == CancelKind::User
        ));
        drop(cancelled);
        assert_sliding_empty(&limiter, 1);
    }

    #[test]
    fn sliding_async_terminal_expiry_parks_until_cancellation_without_self_waking() {
        let (cx, clock) = virtual_context(Budget::INFINITE);
        clock.advance_to(Time::MAX);
        let limiter = SlidingWindowRateLimiter::new(RateLimitPolicy {
            rate: 1,
            period: Duration::from_millis(100),
            ..Default::default()
        });
        assert!(limiter.try_acquire(1, Time::MAX));
        let counter = Arc::new(CountWake(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut task = Context::from_waker(&waker);
        let mut waiting = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        assert!(waiting.as_mut().poll(&mut task).is_pending());
        assert_eq!(limiter.next_async_wake(), None);
        assert_eq!(counter.0.load(Ordering::Acquire), 0);
        assert_eq!(limiter.changed.waiter_count(), 1);
        cx.cancel_fast(CancelKind::User);
        assert!(counter.0.load(Ordering::Acquire) > 0);
        assert!(matches!(
            waiting.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Cancelled(reason)))
                if reason.kind == CancelKind::User
        ));
        drop(waiting);
        assert_sliding_empty(&limiter, 1);
    }

    #[test]
    fn sliding_async_queue_ids_never_wrap_or_restart_after_reset() {
        let (cx, _) = virtual_context(Budget::INFINITE);
        let limiter = sliding_stalled(1);
        assert!(limiter.try_acquire(1, Time::ZERO));
        limiter.window.write().next_id = Some(u64::MAX);
        let mut task = Context::from_waker(Waker::noop());
        let mut last = Box::pin(limiter.acquire_async_bounded(&cx, 1, 2));
        assert!(last.as_mut().poll(&mut task).is_pending());
        let mut overflow = Box::pin(limiter.acquire_async_bounded(&cx, 1, 2));
        assert!(matches!(
            overflow.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Admission(
                RateLimitError::QueueIdExhausted
            )))
        ));
        drop(overflow);
        limiter.reset();
        assert!(limiter.try_acquire(1, Time::ZERO));
        assert!(matches!(
            last.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Admission(
                RateLimitError::Cancelled
            )))
        ));
        drop(last);
        assert_sliding_empty(&limiter, 1);
        assert!(limiter.window.read().next_id.is_none());
    }

    #[test]
    fn sliding_async_cancellation_after_grant_refunds_before_handoff() {
        let (cancelled_cx, _) = virtual_context(Budget::INFINITE);
        let (surviving_cx, _) = virtual_context(Budget::INFINITE);
        let limiter = sliding_stalled(3);
        let held = limiter.acquire_permit(3, Time::ZERO).unwrap();
        let mut task = Context::from_waker(Waker::noop());
        let mut first = Box::pin(limiter.acquire_async_bounded(&cancelled_cx, 1, 2));
        let mut second = Box::pin(limiter.acquire_async_bounded(&surviving_cx, 2, 2));
        assert!(first.as_mut().poll(&mut task).is_pending());
        assert!(second.as_mut().poll(&mut task).is_pending());
        drop(held);
        match second.as_mut().poll(&mut task) {
            Poll::Ready(Ok(permit)) => permit.commit(),
            _ => panic!("refunded credit must grant both FIFO owners"),
        }
        drop(second);
        assert_eq!(limiter.window.read().cost, 3);
        cancelled_cx.cancel_fast(CancelKind::User);
        assert!(matches!(
            first.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Cancelled(reason)))
                if reason.kind == CancelKind::User
        ));
        drop(first);
        assert_sliding_empty(&limiter, 2);
        assert!(limiter.try_acquire(1, Time::ZERO));
        assert!(!limiter.try_acquire(1, Time::ZERO));
    }

    #[test]
    fn sliding_async_masked_expired_context_parks_until_unmask() {
        let (cx, clock) = virtual_context(Budget::new().with_deadline(Time::from_millis(1)));
        let limiter = sliding_stalled(1);
        let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
        let mut waiting = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        let counter = Arc::new(CountWake(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut task = Context::from_waker(&waker);
        clock.advance_to(Time::from_millis(2));
        cx.masked(|| {
            for _ in 0..3 {
                assert!(waiting.as_mut().poll(&mut task).is_pending());
                assert_eq!(counter.0.load(Ordering::Acquire), 0);
                assert_eq!(cx.inner.read().cancel_waker_registrations.len(), 1);
            }
        });
        assert_eq!(limiter.changed.waiter_count(), 1);
        assert!(counter.0.load(Ordering::Acquire) > 0);
        assert!(matches!(
            waiting.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Cancelled(reason)))
                if reason.kind == CancelKind::Deadline
        ));
        drop(waiting);
        assert_sliding_empty(&limiter, 1);
        drop(held);
        assert_sliding_empty(&limiter, 0);
    }

    #[test]
    fn sliding_native_cancel_reset_and_refund_wake_actually_parked_owners() {
        for workers in [1, 2] {
            native(workers, |cx| async move {
                for mode in 0..3 {
                    let limiter = Arc::new(sliding_stalled(1));
                    let mut held = Some(limiter.acquire_permit(1, cx.now()).unwrap());
                    let child_limiter = Arc::clone(&limiter);
                    let mut child = cx
                        .spawn(move |owner| async move {
                            let result = child_limiter.acquire_async_bounded(&owner, 1, 1).await;
                            match mode {
                                0 => assert!(matches!(
                                    result, Err(RateLimitAcquireError::Cancelled(reason))
                                        if reason.kind == CancelKind::User
                                )),
                                1 => assert!(matches!(
                                    result,
                                    Err(RateLimitAcquireError::Admission(
                                        RateLimitError::Cancelled
                                    ))
                                )),
                                _ => result.unwrap().commit(),
                            }
                        })
                        .unwrap();
                    while limiter.changed.waiter_count() != 1 {
                        yield_now().await;
                    }
                    assert_eq!(limiter.queued_count(), 1);
                    match mode {
                        0 => {
                            child = std::thread::spawn(move || {
                                child.abort();
                                child
                            })
                            .join()
                            .unwrap();
                        }
                        1 => limiter.reset(),
                        _ => std::thread::scope(|scope| {
                            scope.spawn(|| drop(held.take())).join().unwrap();
                        }),
                    }
                    child.join(&cx).await.unwrap();
                    drop(held);
                    assert_sliding_empty(&limiter, u64::from(mode == 2));
                    assert_eq!(limiter.metrics().total_waited, 1);
                }
            });
        }
    }

    #[test]
    fn sliding_lab_waits_for_rolling_weighted_expiry_without_a_queue_driver() {
        use crate::{LabConfig, LabRuntime};
        for seed in [17, 41, 93] {
            let mut lab = LabRuntime::new(LabConfig::new(seed).worker_count(2).max_steps(8192));
            let root = lab.state.create_root_region(Budget::INFINITE);
            let (task, mut join) = lab
                .state
                .create_task(root, Budget::INFINITE, async {
                    let cx = Cx::current().unwrap();
                    let limiter = SlidingWindowRateLimiter::new(RateLimitPolicy {
                        rate: 3,
                        period: Duration::from_millis(100),
                        ..Default::default()
                    });
                    crate::time::sleep(cx.now(), Duration::from_millis(20)).await;
                    assert!(limiter.try_acquire(1, cx.now()));
                    crate::time::sleep(cx.now(), Duration::from_millis(17)).await;
                    assert!(limiter.try_acquire(2, cx.now()));
                    let mut waiting = Box::pin(limiter.acquire_async_bounded(&cx, 2, 1));
                    poll_fn(|task| {
                        assert!(waiting.as_mut().poll(task).is_pending());
                        assert_eq!(limiter.changed.waiter_count(), 1);
                        Poll::Ready(())
                    })
                    .await;
                    waiting.await.unwrap().commit();
                    assert_eq!(cx.now(), Time::from_millis(137));
                    assert_sliding_empty(&limiter, 2);
                })
                .unwrap();
            lab.scheduler.lock().schedule(task, 0);
            let virtual_time = lab.run_with_auto_advance();
            let report = lab.run_until_quiescent_with_report();
            assert!(
                matches!(join.try_join(), Ok(Some(()))),
                "{virtual_time:?} {report:?}"
            );
            assert!(lab.state.tasks_is_empty());
            assert!(
                lab.state
                    .obligations_iter()
                    .all(|(_, obligation)| !obligation.is_pending())
            );
            assert!(report.lab_test_passed(), "{report:?}");
        }
    }

    fn fixed_stalled(rate: u32) -> FixedWindowRateLimiter {
        FixedWindowRateLimiter::new(RateLimitPolicy {
            rate,
            period: Duration::ZERO,
            ..Default::default()
        })
    }

    fn assert_fixed_empty(limiter: &FixedWindowRateLimiter, available: u32) {
        assert_eq!(limiter.queued_count(), 0);
        assert_eq!(limiter.changed.waiter_count(), 0);
        assert_eq!(limiter.available_tokens(), available);
    }

    #[test]
    fn fixed_async_weighted_fifo_preserves_unclaimed_grant_generations() {
        let (cx, clock) = virtual_context(Budget::INFINITE);
        let limiter = FixedWindowRateLimiter::new(RateLimitPolicy {
            rate: 3,
            period: Duration::from_millis(100),
            ..Default::default()
        });
        let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
        let mut task = Context::from_waker(Waker::noop());
        let mut head = Box::pin(limiter.acquire_async_bounded(&cx, 3, 2));
        let mut follower = Box::pin(limiter.acquire_async_bounded(&cx, 1, 2));
        assert!(head.as_mut().poll(&mut task).is_pending());
        assert!(follower.as_mut().poll(&mut task).is_pending());
        assert!(
            !limiter.try_acquire(1, Time::ZERO),
            "positive-cost callers cannot barge"
        );
        assert_eq!(
            limiter.retry_after(1, Time::ZERO),
            Duration::from_millis(200),
            "the weighted head and follower reserve two future windows"
        );
        assert_eq!(limiter.retry_after(0, Time::ZERO), Duration::ZERO);
        let mut excess = Box::pin(limiter.acquire_async_bounded(&cx, 1, 2));
        assert!(matches!(
            excess.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Admission(
                RateLimitError::RateLimitExceeded
            )))
        ));
        drop(excess);
        drop(held);
        assert!(follower.as_mut().poll(&mut task).is_pending());
        assert_eq!(
            limiter.available_tokens(),
            0,
            "the unpolled FIFO head owns its grant"
        );
        assert_eq!(limiter.queued_count(), 2);

        clock.advance_to(Time::from_millis(100));
        assert!(
            limiter.try_acquire(2, cx.now()),
            "the follower reserves one unit first"
        );
        drop(head);
        assert_eq!(
            limiter.available_tokens(),
            0,
            "an old-window grant cannot refund here"
        );
        match follower.as_mut().poll(&mut task) {
            Poll::Ready(Ok(permit)) => permit.commit(),
            _ => panic!("the follower owns its boundary grant"),
        }
        drop(follower);
        assert_fixed_empty(&limiter, 0);
        assert_eq!(limiter.metrics().total_waited, 2);
        assert_eq!(
            limiter.metrics().total_wait_time,
            Duration::from_millis(100)
        );
    }

    #[test]
    fn fixed_async_retained_grants_count_toward_the_bound_and_refund_on_drop() {
        let (cx, clock) = virtual_context(Budget::INFINITE);
        let limiter = FixedWindowRateLimiter::new(RateLimitPolicy {
            rate: 1,
            period: Duration::from_millis(100),
            ..Default::default()
        });
        assert!(limiter.try_acquire(1, Time::ZERO));
        let mut task = Context::from_waker(Waker::noop());
        let mut owner = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        assert!(owner.as_mut().poll(&mut task).is_pending());
        clock.advance_to(Time::from_millis(100));
        assert!(
            limiter.try_acquire(0, cx.now()),
            "an observation drives queued grants"
        );
        assert_eq!(limiter.queued_count(), 1);
        let mut refused = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        assert!(matches!(
            refused.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Admission(
                RateLimitError::RateLimitExceeded
            )))
        ));
        drop(refused);
        drop(owner);
        assert_fixed_empty(&limiter, 1);
    }

    #[test]
    fn fixed_async_exact_queue_deadline_grants_but_late_observation_times_out() {
        for millis in [100, 101] {
            let (cx, clock) = virtual_context(Budget::INFINITE);
            let limiter = FixedWindowRateLimiter::new(RateLimitPolicy {
                rate: 1,
                period: Duration::from_millis(100),
                wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(100)),
                ..Default::default()
            });
            assert!(limiter.try_acquire(1, Time::ZERO));
            let mut task = Context::from_waker(Waker::noop());
            let mut owner = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
            assert!(owner.as_mut().poll(&mut task).is_pending());
            clock.advance_to(Time::from_millis(millis));
            if millis == 100 {
                match owner.as_mut().poll(&mut task) {
                    Poll::Ready(Ok(permit)) => permit.commit(),
                    _ => panic!("quota at the exact queue deadline must be granted"),
                }
            } else {
                assert!(matches!(
                    owner.as_mut().poll(&mut task),
                    Poll::Ready(Err(RateLimitAcquireError::Admission(
                        RateLimitError::Timeout { waited }
                    ))) if waited == Duration::from_millis(101)
                ));
            }
            drop(owner);
            assert_fixed_empty(&limiter, u32::from(millis == 101));
        }
    }

    #[test]
    fn fixed_async_sub_millisecond_queue_timeout_does_not_truncate() {
        let (cx, clock) = virtual_context(Budget::INFINITE);
        let limiter = FixedWindowRateLimiter::new(RateLimitPolicy {
            rate: 1,
            period: Duration::ZERO,
            wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_micros(500)),
            ..Default::default()
        });
        let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
        let mut task = Context::from_waker(Waker::noop());
        let mut owner = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        assert!(owner.as_mut().poll(&mut task).is_pending());
        clock.advance_to(Time::from_nanos(499_999));
        assert!(owner.as_mut().poll(&mut task).is_pending());
        clock.advance_to(Time::from_nanos(500_000));
        assert!(matches!(
            owner.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Admission(RateLimitError::Timeout { waited })))
                if waited == Duration::from_micros(500)
        ));
        drop(owner);
        drop(held);
        assert_fixed_empty(&limiter, 1);
    }

    #[test]
    fn fixed_async_stalled_and_unrepresentable_windows_park_without_self_waking() {
        for terminal in [false, true] {
            let (cx, clock) = virtual_context(Budget::INFINITE);
            let now = if terminal { Time::MAX } else { Time::ZERO };
            clock.advance_to(now);
            let limiter = FixedWindowRateLimiter::new(RateLimitPolicy {
                rate: 1,
                period: if terminal {
                    Duration::from_millis(1)
                } else {
                    Duration::ZERO
                },
                ..Default::default()
            });
            assert!(limiter.try_acquire(1, now));
            let counter = Arc::new(CountWake(AtomicUsize::new(0)));
            let waker = Waker::from(Arc::clone(&counter));
            let mut task = Context::from_waker(&waker);
            let mut owner = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
            assert!(owner.as_mut().poll(&mut task).is_pending());
            assert_eq!(limiter.next_async_wake(now), None);
            assert_eq!(counter.0.load(Ordering::Acquire), 0);
            assert_eq!(limiter.changed.waiter_count(), 1);
            limiter.reset();
            assert!(counter.0.load(Ordering::Acquire) > 0);
            assert!(matches!(
                owner.as_mut().poll(&mut task),
                Poll::Ready(Err(RateLimitAcquireError::Admission(
                    RateLimitError::Cancelled
                )))
            ));
            drop(owner);
            assert_fixed_empty(&limiter, 1);
        }
    }

    #[test]
    fn fixed_async_without_timer_claims_existing_quota_but_never_refills() {
        type TimeOnly = crate::cx::cap::CapSet<false, true, false, false, false>;
        let cx = Cx::for_testing().restrict::<TimeOnly>();
        let limiter = fixed_stalled(1);
        let mut task = Context::from_waker(Waker::noop());
        let mut immediate = Box::pin(limiter.acquire_async_bounded(&cx, 1, 0));
        match immediate.as_mut().poll(&mut task) {
            Poll::Ready(Ok(permit)) => permit.commit(),
            _ => panic!("existing quota needs no clock"),
        }
        drop(immediate);
        let mut waiting = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        assert!(matches!(
            waiting.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::TimerUnavailable))
        ));
        drop(waiting);
        let mut impossible = Box::pin(limiter.acquire_async_bounded(&cx, 2, 1));
        assert!(matches!(
            impossible.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Admission(
                RateLimitError::RateLimitExceeded
            )))
        ));
        drop(impossible);
        cx.cancel_fast(CancelKind::User);
        let mut cancelled = Box::pin(limiter.acquire_async_bounded(&cx, 0, 0));
        assert!(matches!(
            cancelled.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Cancelled(reason))) if reason.kind == CancelKind::User
        ));
        drop(cancelled);
        assert_fixed_empty(&limiter, 0);
    }

    #[test]
    fn fixed_async_queue_ids_never_wrap_or_restart_after_reset() {
        let (cx, _) = virtual_context(Budget::INFINITE);
        let limiter = fixed_stalled(1);
        assert!(limiter.try_acquire(1, Time::ZERO));
        limiter.state.lock().next_id = Some(u64::MAX);
        let mut task = Context::from_waker(Waker::noop());
        let mut last = Box::pin(limiter.acquire_async_bounded(&cx, 1, 2));
        assert!(last.as_mut().poll(&mut task).is_pending());
        let mut exhausted = Box::pin(limiter.acquire_async_bounded(&cx, 1, 2));
        assert!(matches!(
            exhausted.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Admission(
                RateLimitError::QueueIdExhausted
            )))
        ));
        drop(exhausted);
        limiter.reset();
        drop(last);
        assert!(limiter.try_acquire(1, Time::ZERO));
        let mut after_reset = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        assert!(matches!(
            after_reset.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Admission(
                RateLimitError::QueueIdExhausted
            )))
        ));
        drop(after_reset);
        assert_fixed_empty(&limiter, 0);
    }

    #[test]
    fn fixed_async_drop_reads_current_time_before_granting_a_follower() {
        let (cx, clock) = virtual_context(Budget::INFINITE);
        let limiter = FixedWindowRateLimiter::new(RateLimitPolicy {
            rate: 1,
            period: Duration::ZERO,
            wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(10)),
            ..Default::default()
        });
        let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
        let mut task = Context::from_waker(Waker::noop());
        let mut head = Box::pin(limiter.acquire_async_bounded(&cx, 1, 2));
        let mut follower = Box::pin(limiter.acquire_async_bounded(&cx, 1, 2));
        assert!(head.as_mut().poll(&mut task).is_pending());
        assert!(follower.as_mut().poll(&mut task).is_pending());
        drop(held);
        clock.advance_to(Time::from_millis(5));
        assert!(limiter.try_acquire(0, cx.now()));
        clock.advance_to(Time::from_millis(20));
        drop(head);
        assert!(matches!(
            follower.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Admission(RateLimitError::Timeout { waited })))
                if waited == Duration::from_millis(20)
        ));
        drop(follower);
        assert_fixed_empty(&limiter, 1);
    }

    #[test]
    fn fixed_async_waker_panics_cannot_interrupt_refund_publication() {
        let (cx, _) = virtual_context(Budget::INFINITE);
        let limiter = fixed_stalled(1);
        let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
        let mut owner = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        let mut task = Context::from_waker(Waker::noop());
        assert!(owner.as_mut().poll(&mut task).is_pending());
        let hostile_waker = Waker::from(Arc::new(PanicWake));
        let mut hostile = Box::pin(limiter.changed.notified());
        assert!(
            hostile
                .as_mut()
                .poll(&mut Context::from_waker(&hostile_waker))
                .is_pending()
        );
        drop(held);
        match owner.as_mut().poll(&mut task) {
            Poll::Ready(Ok(permit)) => permit.commit(),
            _ => panic!("refunded quota survives a hostile wake callback"),
        }
        drop(hostile);
        drop(owner);
        assert_fixed_empty(&limiter, 0);
    }

    #[test]
    fn fixed_native_cancel_reset_and_refund_wake_actually_parked_owners() {
        for workers in [1, 2] {
            native(workers, |cx| async move {
                for mode in 0..3 {
                    let limiter = Arc::new(fixed_stalled(1));
                    let mut held = Some(limiter.acquire_permit(1, cx.now()).unwrap());
                    let child_limiter = Arc::clone(&limiter);
                    let mut child = cx
                        .spawn(move |owner| async move {
                            let result = child_limiter.acquire_async_bounded(&owner, 1, 1).await;
                            match mode {
                                0 => assert!(matches!(
                                    result, Err(RateLimitAcquireError::Cancelled(reason))
                                        if reason.kind == CancelKind::User
                                )),
                                1 => assert!(matches!(
                                    result,
                                    Err(RateLimitAcquireError::Admission(
                                        RateLimitError::Cancelled
                                    ))
                                )),
                                _ => result.unwrap().commit(),
                            }
                        })
                        .unwrap();
                    while limiter.changed.waiter_count() != 1 {
                        yield_now().await;
                    }
                    assert_eq!(limiter.queued_count(), 1);
                    match mode {
                        0 => {
                            child = std::thread::spawn(move || {
                                child.abort();
                                child
                            })
                            .join()
                            .unwrap();
                        }
                        1 => limiter.reset(),
                        _ => std::thread::scope(|scope| {
                            scope.spawn(|| drop(held.take())).join().unwrap();
                        }),
                    }
                    child.join(&cx).await.unwrap();
                    drop(held);
                    assert_fixed_empty(&limiter, u32::from(mode != 2));
                    assert_eq!(limiter.metrics().total_waited, 1);
                }
            });
        }
    }

    #[test]
    fn fixed_native_timeouts_and_owner_deadlines_wake_without_refill() {
        for workers in [1, 2] {
            native(workers, |cx| async move {
                for inherited in [false, true] {
                    let timeout = Duration::from_millis(250);
                    let spec = if inherited {
                        ChildRegionSpec::inherit()
                            .with_budget(Budget::new().with_deadline(cx.now() + timeout))
                    } else {
                        ChildRegionSpec::inherit()
                    };
                    let region = cx.open_child_region(spec).await.unwrap();
                    let limiter = Arc::new(FixedWindowRateLimiter::new(RateLimitPolicy {
                        rate: 1,
                        period: Duration::ZERO,
                        wait_strategy: if inherited {
                            WaitStrategy::Block
                        } else {
                            WaitStrategy::BlockWithTimeout(timeout)
                        },
                        ..Default::default()
                    }));
                    let held = limiter.acquire_permit(1, cx.now()).unwrap();
                    let child_limiter = Arc::clone(&limiter);
                    let mut child = region
                        .cx()
                        .spawn(move |owner| async move {
                            let result = child_limiter.acquire_async_bounded(&owner, 1, 1).await;
                            if inherited {
                                assert!(matches!(
                                    result, Err(RateLimitAcquireError::Cancelled(reason))
                                        if reason.kind == CancelKind::Deadline
                                ));
                            } else {
                                assert!(matches!(
                                    result, Err(RateLimitAcquireError::Admission(
                                        RateLimitError::Timeout { waited }
                                    )) if waited >= timeout
                                ));
                            }
                        })
                        .unwrap();
                    while limiter.changed.waiter_count() != 1 {
                        yield_now().await;
                    }
                    assert_eq!(limiter.queued_count(), 1);
                    child.join(&cx).await.unwrap();
                    region.close().await.unwrap();
                    assert_fixed_empty(&limiter, 0);
                    drop(held);
                    assert_fixed_empty(&limiter, 1);
                }
            });
        }
    }

    #[test]
    fn fixed_lab_drives_absolute_boundaries_and_weighted_fifo() {
        use crate::{LabConfig, LabRuntime};
        for seed in [17, 41, 93] {
            let mut lab = LabRuntime::new(LabConfig::new(seed).worker_count(2).max_steps(8192));
            let root = lab.state.create_root_region(Budget::INFINITE);
            let (task, mut join) = lab
                .state
                .create_task(root, Budget::INFINITE, async {
                    let cx = Cx::current().unwrap();
                    crate::time::sleep(cx.now(), Duration::from_millis(713)).await;
                    let limiter = FixedWindowRateLimiter::new(RateLimitPolicy {
                        rate: 2,
                        period: Duration::from_millis(100),
                        ..Default::default()
                    });
                    assert!(limiter.try_acquire(2, cx.now()));
                    let mut head = Box::pin(limiter.acquire_async_bounded(&cx, 2, 2));
                    poll_fn(|task| {
                        assert!(head.as_mut().poll(task).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    limiter
                        .acquire_async_bounded(&cx, 1, 2)
                        .await
                        .unwrap()
                        .commit();
                    assert_eq!(cx.now(), Time::from_millis(900));
                    head.await.unwrap().commit();
                    assert_fixed_empty(&limiter, 1);

                    let fractional = FixedWindowRateLimiter::new(RateLimitPolicy {
                        rate: 1,
                        period: Duration::from_micros(1_900),
                        ..Default::default()
                    });
                    assert!(fractional.try_acquire(1, cx.now()));
                    crate::time::sleep(cx.now(), Duration::from_micros(500)).await;
                    fractional
                        .acquire_async_bounded(&cx, 1, 1)
                        .await
                        .unwrap()
                        .commit();
                    assert_eq!(cx.now(), Time::from_millis(902));
                    assert_fixed_empty(&fractional, 0);
                })
                .unwrap();
            lab.scheduler.lock().schedule(task, 0);
            let virtual_time = lab.run_with_auto_advance();
            let report = lab.run_until_quiescent_with_report();
            assert!(
                matches!(join.try_join(), Ok(Some(()))),
                "{virtual_time:?} {report:?}"
            );
            assert!(lab.state.tasks_is_empty());
            assert!(
                lab.state
                    .obligations_iter()
                    .all(|(_, obligation)| !obligation.is_pending())
            );
            assert!(report.lab_test_passed(), "{report:?}");
        }
    }

    #[test]
    fn reset_invalidates_refunds_from_both_async_admission_paths() {
        for with_timer in [false, true] {
            let cx = if with_timer {
                virtual_context(Budget::INFINITE).0
            } else {
                Cx::for_testing()
            };
            let limiter = stalled(1);
            let mut task = Context::from_waker(Waker::noop());
            let mut immediate = Box::pin(limiter.acquire_async_bounded(&cx, 1, 0));
            let permit = match immediate.as_mut().poll(&mut task) {
                Poll::Ready(Ok(permit)) => permit,
                _ => panic!("existing credit must admit immediately, timer={with_timer}"),
            };
            drop(immediate);

            limiter.reset();
            assert!(limiter.try_acquire(1, Time::ZERO));
            drop(permit);
            assert_empty(&limiter, 0);
            assert!(!limiter.try_acquire(1, Time::ZERO));
        }
    }

    #[test]
    fn time_only_context_can_claim_existing_tokens_without_a_driver() {
        type TimeOnly = crate::cx::cap::CapSet<false, true, false, false, false>;
        let cx = Cx::for_testing().restrict::<TimeOnly>();
        let limiter = stalled(1);
        let mut task = Context::from_waker(Waker::noop());
        let mut immediate = Box::pin(limiter.acquire_async_bounded(&cx, 1, 0));
        let permit = match immediate.as_mut().poll(&mut task) {
            Poll::Ready(Ok(permit)) => permit,
            _ => panic!("existing credit must be available without a timer"),
        };
        drop(immediate);
        let mut waiting = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        assert!(matches!(
            waiting.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::TimerUnavailable))
        ));
        drop(waiting);
        assert_empty(&limiter, 0);
        drop(permit);
        assert_empty(&limiter, 1);

        cx.cancel_fast(CancelKind::User);
        let mut cancelled = Box::pin(limiter.acquire_async_bounded(&cx, 1, 0));
        assert!(matches!(
            cancelled.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Cancelled(reason)))
                if reason.kind == CancelKind::User
        ));
        drop(cancelled);
        assert_empty(&limiter, 1);
    }

    async fn fifo_refund_scenario(cx: Cx) {
        let limiter = Arc::new(stalled(3));
        let held = limiter.acquire_permit(3, cx.now()).unwrap();
        let order = Arc::new(StdMutex::new(Vec::new()));
        let release = Arc::new(AtomicBool::new(false));
        let changed = Arc::new(Notify::new());

        let first_limiter = Arc::clone(&limiter);
        let first_order = Arc::clone(&order);
        let first_release = Arc::clone(&release);
        let first_changed = Arc::clone(&changed);
        let mut first = cx
            .spawn(move |owner| async move {
                let _permit = first_limiter
                    .acquire_async_bounded(&owner, 3, 2)
                    .await
                    .unwrap();
                first_order.lock().unwrap().push(1);
                first_changed.notify_waiters();
                first_changed
                    .wait_until(|| first_release.load(Ordering::Acquire))
                    .await;
            })
            .unwrap();
        wait_parked(&limiter, 1).await;

        let second_limiter = Arc::clone(&limiter);
        let second_order = Arc::clone(&order);
        let mut second = cx
            .spawn(move |owner| async move {
                let permit = second_limiter
                    .acquire_async_bounded(&owner, 1, 2)
                    .await
                    .unwrap();
                second_order.lock().unwrap().push(2);
                permit.commit();
            })
            .unwrap();
        wait_parked(&limiter, 2).await;
        assert_eq!(limiter.wait_queue.read().len(), 2);
        assert!(order.lock().unwrap().is_empty());

        std::thread::scope(|scope| {
            scope.spawn(move || drop(held)).join().unwrap();
        });
        changed
            .wait_until(|| !order.lock().unwrap().is_empty())
            .await;
        assert_eq!(*order.lock().unwrap(), vec![1]);
        assert_eq!(limiter.available_tokens(), 0);
        release.store(true, Ordering::Release);
        changed.notify_waiters();
        first.join(&cx).await.unwrap();
        second.join(&cx).await.unwrap();
        assert_eq!(*order.lock().unwrap(), vec![1, 2]);
        assert_empty(&limiter, 2);
    }

    #[test]
    fn native_refunds_wake_weighted_fifo_and_commit_consumes_credit() {
        for workers in [1, 2] {
            native(workers, fifo_refund_scenario);
        }
    }

    #[test]
    fn native_cancellation_and_reset_wake_actually_parked_owners() {
        for workers in [1, 2] {
            native(workers, |cx| async move {
                for reset in [false, true] {
                    let limiter = Arc::new(stalled(1));
                    let held = limiter.acquire_permit(1, cx.now()).unwrap();
                    let child_limiter = Arc::clone(&limiter);
                    let mut child = cx
                        .spawn(move |owner| async move {
                            let result = child_limiter.acquire_async_bounded(&owner, 1, 1).await;
                            if reset {
                                assert!(matches!(
                                    result,
                                    Err(RateLimitAcquireError::Admission(
                                        RateLimitError::Cancelled
                                    ))
                                ));
                            } else {
                                assert!(matches!(
                                    result,
                                    Err(RateLimitAcquireError::Cancelled(reason))
                                        if reason.kind == CancelKind::User
                                ));
                            }
                        })
                        .unwrap();
                    wait_parked(&limiter, 1).await;
                    if reset {
                        limiter.reset();
                    } else {
                        child = std::thread::spawn(move || {
                            child.abort();
                            child
                        })
                        .join()
                        .unwrap();
                    }
                    child.join(&cx).await.unwrap();
                    assert_empty(&limiter, u32::from(reset));
                    drop(held);
                    assert_empty(&limiter, 1);
                }
            });
        }
    }

    #[test]
    fn native_removing_a_raw_head_wakes_a_zero_rate_follower() {
        for workers in [1, 2] {
            native(workers, |cx| async move {
                let limiter = Arc::new(stalled(3));
                let held = limiter.acquire_permit(1, cx.now()).unwrap();
                let head = limiter.acquire_queued_bounded(3, cx.now(), 2).unwrap();
                let child_limiter = Arc::clone(&limiter);
                let mut child = cx
                    .spawn(move |owner| async move {
                        child_limiter
                            .acquire_async_bounded(&owner, 1, 2)
                            .await
                            .unwrap()
                            .commit();
                    })
                    .unwrap();
                wait_parked(&limiter, 1).await;
                assert_eq!(limiter.available_tokens(), 2);
                std::thread::scope(|scope| {
                    scope.spawn(move || drop(head)).join().unwrap();
                });
                child.join(&cx).await.unwrap();
                assert_empty(&limiter, 1);
                drop(held);
                assert_empty(&limiter, 2);
            });
        }
    }

    #[test]
    fn native_tokens_arrive_without_an_external_queue_driver() {
        for workers in [1, 2] {
            native(workers, |cx| async move {
                let limiter = RateLimiter::new(RateLimitPolicy {
                    rate: 1,
                    period: Duration::from_millis(250),
                    burst: 1,
                    ..Default::default()
                });
                let started = cx.now();
                assert!(limiter.try_acquire(1, started));
                let mut waiting = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
                poll_fn(|task| {
                    assert!(waiting.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                assert_eq!(limiter.changed.waiter_count(), 1);
                waiting.await.unwrap().commit();
                assert!(cx.now().as_millis() >= started.as_millis() + 250);
                assert_empty(&limiter, 0);
            });
        }
    }

    #[test]
    fn native_queue_timeout_and_owner_deadline_wake_without_refill() {
        for workers in [1, 2] {
            native(workers, |cx| async move {
                for inherited in [false, true] {
                    let timeout = Duration::from_millis(250);
                    let mut spec = ChildRegionSpec::inherit();
                    if inherited {
                        spec = spec.with_budget(Budget::new().with_deadline(cx.now() + timeout));
                    }
                    let parent = cx.open_child_region(spec).await.unwrap();
                    let limiter = Arc::new(RateLimiter::new(RateLimitPolicy {
                        rate: 0,
                        burst: 1,
                        wait_strategy: if inherited {
                            WaitStrategy::Block
                        } else {
                            WaitStrategy::BlockWithTimeout(timeout)
                        },
                        ..Default::default()
                    }));
                    let held = limiter.acquire_permit(1, cx.now()).unwrap();
                    let child_limiter = Arc::clone(&limiter);
                    let mut child = parent
                        .cx()
                        .spawn(move |owner| async move {
                            let result = child_limiter.acquire_async_bounded(&owner, 1, 1).await;
                            if inherited {
                                assert!(matches!(
                                    result,
                                    Err(RateLimitAcquireError::Cancelled(reason))
                                        if reason.kind == CancelKind::Deadline
                                ));
                            } else {
                                assert!(matches!(
                                    result,
                                    Err(RateLimitAcquireError::Admission(
                                        RateLimitError::Timeout { waited }
                                    )) if waited >= timeout
                                ));
                            }
                        })
                        .unwrap();
                    wait_parked(&limiter, 1).await;
                    child.join(&cx).await.unwrap();
                    assert_empty(&limiter, 0);
                    drop(held);
                    parent.close().await.unwrap();
                }
            });
        }
    }

    #[test]
    fn async_bound_and_drop_account_for_pending_and_unclaimed_credit() {
        let (cx, _) = virtual_context(Budget::INFINITE);
        let limiter = stalled(1);
        let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
        let mut task = Context::from_waker(Waker::noop());
        let mut waiting = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        assert!(waiting.as_mut().poll(&mut task).is_pending());
        assert_eq!(limiter.wait_queue.read().len(), 1);

        let mut full = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        assert!(matches!(
            full.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Admission(
                RateLimitError::RateLimitExceeded
            )))
        ));
        drop(full);
        drop(waiting);
        assert_empty(&limiter, 0);

        let mut waiting = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        assert!(waiting.as_mut().poll(&mut task).is_pending());
        drop(held);
        assert!(limiter.process_queue(Time::ZERO).is_some());
        assert_eq!(limiter.pending_queue_count.load(Ordering::Acquire), 0);
        assert_eq!(limiter.wait_queue.read().len(), 1);
        let mut full = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        assert!(matches!(
            full.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Admission(
                RateLimitError::RateLimitExceeded
            )))
        ));
        drop(full);
        drop(waiting);
        assert_empty(&limiter, 1);

        let mut committed = Box::pin(limiter.acquire_async_bounded(&cx, 1, 0));
        match committed.as_mut().poll(&mut task) {
            Poll::Ready(Ok(permit)) => permit.commit(),
            _ => panic!("dropping the unclaimed grant must restore immediate quota"),
        }
        drop(committed);
        assert_empty(&limiter, 0);
    }

    #[test]
    fn dropping_an_async_grant_uses_current_time_before_handing_off() {
        let (cx, clock) = virtual_context(Budget::INFINITE);
        let limiter = RateLimiter::new(RateLimitPolicy {
            rate: 0,
            burst: 1,
            wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(10)),
            ..Default::default()
        });
        let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
        let mut task = Context::from_waker(Waker::noop());
        let mut first = Box::pin(limiter.acquire_async_bounded(&cx, 1, 2));
        assert!(first.as_mut().poll(&mut task).is_pending());
        let mut follower = limiter.acquire_queued_bounded(1, Time::ZERO, 2).unwrap();
        drop(held);
        clock.advance_to(Time::from_millis(5));
        assert!(limiter.process_queue(cx.now()).is_some());
        assert_eq!(limiter.available_tokens(), 0);

        // The future has not been polled since time zero. Its drop must use
        // the captured clock, so it cannot grant the now-expired follower.
        clock.advance_to(Time::from_millis(20));
        drop(first);
        assert!(matches!(
            follower.poll_claim(cx.now()),
            Err(RateLimitError::Timeout { waited }) if waited == Duration::from_millis(20)
        ));
        drop(follower);
        assert_empty(&limiter, 1);
    }

    #[test]
    fn an_expired_masked_context_parks_until_a_real_event() {
        let (cx, clock) = virtual_context(Budget::new().with_deadline(Time::from_millis(1)));
        let limiter = stalled(1);
        let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
        let mut waiting = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        let counter = Arc::new(CountWake(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut task = Context::from_waker(&waker);
        clock.advance_to(Time::from_millis(2));
        cx.masked(|| {
            for _ in 0..3 {
                assert!(waiting.as_mut().poll(&mut task).is_pending());
                assert_eq!(counter.0.load(Ordering::Acquire), 0);
                assert_eq!(cx.inner.read().cancel_waker_registrations.len(), 1);
            }
        });
        assert_eq!(limiter.changed.waiter_count(), 1);
        assert!(
            counter.0.load(Ordering::Acquire) > 0,
            "unmask wakes the queued owner"
        );
        assert!(matches!(
            waiting.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Cancelled(reason)))
                if reason.kind == CancelKind::Deadline
        ));
        drop(waiting);
        assert_empty(&limiter, 0);
        drop(held);
        assert_empty(&limiter, 1);
    }

    #[test]
    fn lab_drives_weighted_fifo_timeouts_and_fractional_periods() {
        use crate::{LabConfig, LabRuntime};
        for seed in [17, 41, 93] {
            let mut lab = LabRuntime::new(LabConfig::new(seed).worker_count(2).max_steps(8192));
            let root = lab.state.create_root_region(Budget::INFINITE);
            let (task, mut join) = lab
                .state
                .create_task(root, Budget::INFINITE, async {
                    let cx = Cx::current().unwrap();
                    crate::time::sleep(cx.now(), Duration::from_millis(713)).await;

                    let limiter = RateLimiter::new(RateLimitPolicy {
                        rate: 1,
                        period: Duration::from_millis(100),
                        burst: 3,
                        ..Default::default()
                    });
                    let started = cx.now();
                    assert!(limiter.try_acquire(3, started));
                    let mut raw_head = limiter.acquire_queued_bounded(3, started, 2).unwrap();
                    limiter
                        .acquire_async_bounded(&cx, 1, 2)
                        .await
                        .unwrap()
                        .commit();
                    assert_eq!(cx.now(), started + Duration::from_millis(400));
                    raw_head.poll_claim(cx.now()).unwrap().unwrap().commit();
                    drop(raw_head);
                    assert_empty(&limiter, 0);

                    // The async follower must drive an unpolled predecessor's
                    // earlier timeout even though it already has enough tokens.
                    let limiter = RateLimiter::new(RateLimitPolicy {
                        rate: 1,
                        period: Duration::from_millis(200),
                        burst: 2,
                        wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(100)),
                        ..Default::default()
                    });
                    let started = cx.now();
                    let held = limiter.acquire_permit(1, started).unwrap();
                    let mut raw_head = limiter.acquire_queued_bounded(2, started, 2).unwrap();
                    crate::time::sleep(cx.now(), Duration::from_millis(50)).await;
                    let permit = limiter.acquire_async_bounded(&cx, 1, 2).await.unwrap();
                    assert_eq!(cx.now(), started + Duration::from_millis(100));
                    assert!(matches!(
                        raw_head.poll_claim(cx.now()),
                        Err(RateLimitError::Timeout { waited })
                            if waited == Duration::from_millis(100)
                    ));
                    drop(raw_head);
                    drop(permit);
                    drop(held);
                    assert_empty(&limiter, 2);

                    let limiter = RateLimiter::new(RateLimitPolicy {
                        rate: 1,
                        period: Duration::from_millis(100),
                        burst: 1,
                        wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(100)),
                        ..Default::default()
                    });
                    let started = cx.now();
                    assert!(limiter.try_acquire(1, started));
                    limiter
                        .acquire_async_bounded(&cx, 1, 1)
                        .await
                        .unwrap()
                        .commit();
                    assert_eq!(cx.now(), started + Duration::from_millis(100));
                    assert_empty(&limiter, 0);

                    // Whole-ms accounting must wake at the absolute boundary,
                    // not add a rounded duration to this half-ms starting time.
                    crate::time::sleep(cx.now(), Duration::from_micros(500)).await;
                    let limiter = RateLimiter::new(RateLimitPolicy {
                        rate: 1,
                        period: Duration::from_micros(1_900),
                        burst: 1,
                        ..Default::default()
                    });
                    let started = cx.now();
                    assert!(limiter.try_acquire(1, started));
                    limiter
                        .acquire_async_bounded(&cx, 1, 1)
                        .await
                        .unwrap()
                        .commit();
                    assert_eq!(cx.now(), Time::from_millis(started.as_millis() + 2));
                    assert_empty(&limiter, 0);
                })
                .unwrap();
            lab.scheduler.lock().schedule(task, 0);
            let virtual_time = lab.run_with_auto_advance();
            let report = lab.run_until_quiescent_with_report();
            assert!(
                matches!(join.try_join(), Ok(Some(()))),
                "{virtual_time:?} {report:?}"
            );
            assert!(lab.state.tasks_is_empty());
            assert!(
                lab.state
                    .obligations_iter()
                    .all(|(_, obligation)| !obligation.is_pending())
            );
            assert!(report.lab_test_passed(), "{report:?}");
        }
    }

    struct PanicWake;
    impl Wake for PanicWake {
        fn wake(self: Arc<Self>) {
            panic!("rate-limit notification wake panic");
        }
    }

    struct CountWake(AtomicUsize);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[test]
    fn notification_panics_cannot_interrupt_queue_or_refund_publication() {
        let limiter = stalled(1);
        let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
        let hostile_waker = Waker::from(Arc::new(PanicWake));
        let mut hostile = Box::pin(limiter.changed.notified());
        assert!(
            hostile
                .as_mut()
                .poll(&mut Context::from_waker(&hostile_waker))
                .is_pending()
        );
        let counter = Arc::new(CountWake(AtomicUsize::new(0)));
        let other_waker = Waker::from(Arc::clone(&counter));
        let mut other = Box::pin(limiter.changed.notified());
        assert!(
            other
                .as_mut()
                .poll(&mut Context::from_waker(&other_waker))
                .is_pending()
        );

        let queued = limiter.acquire_queued_bounded(1, Time::ZERO, 1).unwrap();
        assert_eq!(counter.0.load(Ordering::Acquire), 1);
        assert_eq!(limiter.wait_queue.read().len(), 1);
        drop(queued);
        drop(hostile);
        drop(other);

        let mut hostile = Box::pin(limiter.changed.notified());
        assert!(
            hostile
                .as_mut()
                .poll(&mut Context::from_waker(&hostile_waker))
                .is_pending()
        );
        drop(held);
        drop(hostile);
        assert_empty(&limiter, 1);
    }

    #[test]
    fn crossing_an_owner_deadline_before_queue_inspection_cannot_park() {
        use crate::time::TimeSource;

        #[derive(Debug, Default)]
        struct CrossingClock {
            reads: AtomicUsize,
        }
        impl TimeSource for CrossingClock {
            fn now(&self) -> Time {
                if self.reads.fetch_add(1, Ordering::SeqCst) < 4 {
                    Time::ZERO
                } else {
                    Time::from_millis(1)
                }
            }
        }

        let clock = Arc::new(CrossingClock::default());
        let driver = TimerDriverHandle::new(Arc::new(TimerDriver::with_clock(Arc::clone(&clock))));
        let cx: Cx = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(0, 0),
            Budget::new().with_deadline(Time::from_millis(1)),
            None,
            None,
            None,
            Some(driver),
            None,
        );
        let limiter = stalled(1);
        let held = limiter.acquire_permit(1, Time::ZERO).unwrap();
        clock.reads.store(0, Ordering::SeqCst);
        let mut waiting = Box::pin(limiter.acquire_async_bounded(&cx, 1, 1));
        let mut task = Context::from_waker(Waker::noop());
        assert!(matches!(
            waiting.as_mut().poll(&mut task),
            Poll::Ready(Err(RateLimitAcquireError::Cancelled(reason)))
                if reason.kind == CancelKind::Deadline
        ));
        assert_eq!(limiter.metrics().total_waited, 1);
        assert!(clock.reads.load(Ordering::SeqCst) >= 5);
        drop(waiting);
        assert_empty(&limiter, 0);
        drop(held);
        assert_empty(&limiter, 1);
    }

    #[test]
    fn refill_at_max_time_preserves_a_nonempty_burst() {
        let limiter = RateLimiter::new(RateLimitPolicy {
            rate: u32::MAX,
            period: Duration::from_millis(1),
            burst: 2,
            ..Default::default()
        });

        limiter.refill(Time::MAX);
        assert_eq!(limiter.available_tokens(), 2);
        assert!(limiter.try_acquire(2, Time::MAX));
        assert!(!limiter.try_acquire(1, Time::MAX));
    }

    #[test]
    fn refund_to_full_discards_fractional_credit_independent_of_queries() {
        let make_limiter = || {
            RateLimiter::new(RateLimitPolicy {
                rate: 1,
                period: Duration::from_millis(10),
                burst: 1,
                ..Default::default()
            })
        };
        let queried = make_limiter();
        let unqueried = make_limiter();
        let queried_permit = queried.acquire_permit(1, Time::ZERO).unwrap();
        let unqueried_permit = unqueried.acquire_permit(1, Time::ZERO).unwrap();

        assert_eq!(
            queried.retry_after(1, Time::from_millis(5)),
            Duration::from_millis(5)
        );
        drop(queried_permit);
        drop(unqueried_permit);

        for limiter in [&queried, &unqueried] {
            assert!(limiter.try_acquire(1, Time::from_millis(5)));
            assert!(!limiter.try_acquire(1, Time::from_millis(10)));
            assert!(limiter.try_acquire(1, Time::from_millis(15)));
        }
    }

    #[test]
    fn async_wake_uses_head_fraction_and_only_representable_progress() {
        let limiter = RateLimiter::new(RateLimitPolicy {
            rate: 1,
            period: Duration::from_micros(1_900),
            burst: 1,
            wait_strategy: WaitStrategy::Block,
            ..Default::default()
        });
        assert!(limiter.try_acquire(1, Time::ZERO));
        let mut head = limiter.acquire_queued_bounded(1, Time::ZERO, 2).unwrap();
        let follower = limiter.acquire_queued_bounded(1, Time::ZERO, 2).unwrap();

        // The rounded policy period is 2 ms. At 1.5 ms, half a token
        // exists: the head needs the 2 ms boundary, irrespective of the
        // follower's demand or the fractional part of the current time.
        assert_eq!(
            limiter.next_async_wake(Time::from_nanos(1_500_000)),
            Some(Time::from_millis(2))
        );
        assert!(
            head.poll_claim(Time::from_nanos(1_999_999))
                .unwrap()
                .is_none()
        );
        head.poll_claim(Time::from_millis(2))
            .unwrap()
            .expect("head should receive the token at the whole-ms boundary")
            .commit();
        assert_eq!(
            limiter.next_async_wake(Time::from_millis(2)),
            Some(Time::from_millis(4))
        );
        drop(follower);

        let saturated = RateLimiter::new(RateLimitPolicy {
            rate: 1,
            period: Duration::from_millis(1),
            burst: 1,
            wait_strategy: WaitStrategy::Block,
            ..Default::default()
        });
        assert!(saturated.try_acquire(1, Time::MAX));
        let mut pending = saturated.acquire_queued_bounded(1, Time::MAX, 1).unwrap();
        assert!(pending.poll_claim(Time::MAX).unwrap().is_none());
        assert_eq!(saturated.next_async_wake(Time::MAX), None);
        drop(pending);

        for (rate, period) in [(0, Duration::from_millis(1)), (1, Duration::ZERO)] {
            let stalled = RateLimiter::new(RateLimitPolicy {
                rate,
                period,
                burst: 1,
                wait_strategy: WaitStrategy::BlockWithTimeout(Duration::from_millis(3)),
                ..Default::default()
            });
            assert!(stalled.try_acquire(1, Time::ZERO));
            let mut pending = stalled.acquire_queued_bounded(1, Time::ZERO, 1).unwrap();
            assert_eq!(
                stalled.next_async_wake(Time::ZERO),
                Some(Time::from_millis(3))
            );
            assert!(matches!(
                pending.poll_claim(Time::from_millis(3)),
                Err(RateLimitError::Timeout { .. })
            ));
        }
    }
}
