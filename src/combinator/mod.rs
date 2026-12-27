//! Combinators for structured concurrency.
//!
//! This module provides the core combinators:
//!
//! - [`join`]: Run multiple operations in parallel, waiting for all
//! - [`race`]: Run multiple operations in parallel, first wins
//! - [`select`]: Wait for the first of two futures
//! - [`timeout`]: Add a deadline to an operation
//! - [`bracket`](mod@bracket): Acquire/use/release resource safety pattern
//! - [`mod@retry`]: Retry with exponential backoff
//! - [`quorum`]: M-of-N completion semantics for consensus patterns
//!   (executed by [`Scope::quorum`](crate::cx::Scope::quorum))
//! - [`mod@hedge`]: Latency hedging - start backup after delay, first wins
//! - [`first_ok`]: Try operations sequentially until one succeeds
//!   (executed by [`Scope::first_ok`](crate::cx::Scope::first_ok) or the
//!   inline [`first_ok!`](crate::first_ok) macro)
//! - [`pipeline`]: Chain transformations with staged processing
//! - [`map_reduce`]: Parallel map followed by monoid-based reduction
//! - [`stream_collect`]: Ordered collection of concurrent region-owned stream work
//! - [`stream_send`]: Backpressured concurrent mapping into bounded channels
//! - [`circuit_breaker`]: Failure detection and prevention
//! - [`bulkhead`]: Resource isolation and concurrency limiting
//! - [`rate_limit`]: Token-bucket, sliding-window, and fixed-window throughput control
//!
//! # Structured fan-out, join, and race
//!
//! <!-- core-api-doctest: join-set-race-join -->
//! ```
//! use asupersync::{CancelReason, Cx, Outcome, main};
//! use asupersync::combinator::{JoinSet, RaceWinner, join2_outcomes, race2_outcomes};
//!
//! #[main]
//! async fn main(cx: &Cx) {
//!     let mut set = JoinSet::in_cx(cx);
//!     set.spawn(cx, |_| async { Ok::<u8, &'static str>(2) })
//!         .expect("spawn successful member");
//!     set.spawn(cx, |_| async { Err::<u8, &'static str>("member failed") })
//!         .expect("spawn failing member");
//!     let members = set.join_all(cx).await;
//!     assert!(members[0].is_ok());
//!     assert!(members[1].is_err());
//!
//!     let (joined, preserved, _) = join2_outcomes(
//!         Outcome::<u8, &str>::Ok(3),
//!         Outcome::<u8, &str>::Err("join failed"),
//!     );
//!     assert!(matches!(joined, Outcome::Err("join failed")));
//!     assert_eq!(preserved, Some(3));
//!
//!     let (winner, which, loser) = race2_outcomes(
//!         RaceWinner::First,
//!         Outcome::<u8, &str>::Ok(5),
//!         Outcome::<u8, &str>::Cancelled(CancelReason::race_loser()),
//!     );
//!     assert!(matches!(winner, Outcome::Ok(5)));
//!     assert!(which.is_first());
//!     assert!(loser.is_cancelled());
//! }
//! ```

/// Counts child terminations independently of a bounded join sweep.
///
/// The executing combinators and the managed supervisor poll a bounded
/// quantum of child handles per coordinator poll, so a sweep over more
/// children spans several polls. A child that finishes at an index the
/// current sweep has already passed wakes the coordinator once, that wake
/// is coalesced with the sweep's own self-wake, and the sweep then ends
/// without revisiting the index; with no other child left to wake it, the
/// coordinator would park forever. Every child carries one of these guards
/// (moved into its future at spawn, so it fires on completion, on
/// cancellation before the first poll, and on unwind), and the coordinator
/// restarts its sweep whenever the tally is ahead of the joins it observed.
pub(crate) struct TerminationTally(pub(crate) std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl TerminationTally {
    /// Tracks only spawns that return an owned join handle. A synchronous
    /// rejection drops the captured guard before returning its error, but
    /// there is no join that could account for that apparent termination.
    pub(crate) fn track_spawn<T, E>(
        terminated: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
        spawn: impl FnOnce(Self) -> Result<T, E>,
    ) -> Result<T, E> {
        let result = spawn(Self(std::sync::Arc::clone(terminated)));
        if result.is_err() {
            terminated.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
        result
    }
}

impl Drop for TerminationTally {
    fn drop(&mut self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Release);
    }
}

// Admission waits defer a masked request rather than completing on its first
// observation. Keep their wake subscription until the acquisition settles so
// unmasking can wake a caller even when no capacity or timer event follows.
struct AdmissionCancellation<'cx, Caps> {
    cx: &'cx crate::cx::Cx<Caps>,
    token: Option<crate::cx::CancelWakerToken>,
}

impl<'cx, Caps> AdmissionCancellation<'cx, Caps> {
    fn new(cx: &'cx crate::cx::Cx<Caps>) -> Self {
        Self { cx, token: None }
    }

    fn register(&mut self, waker: &std::task::Waker) {
        self.token = Some(self.cx.refresh_cancel_waker(self.token, waker));
    }
}

impl<Caps> Drop for AdmissionCancellation<'_, Caps> {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.cx.clear_cancel_waker(token);
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod admission_cancel_tests;

/// Adaptive latency-hedging controllers.
pub mod adaptive_hedge;
#[cfg(test)]
pub mod adaptive_hedge_metamorphic;
pub mod bracket;
#[cfg(test)]
pub mod bracket_metamorphic;
pub mod bulkhead;
#[cfg(test)]
pub mod bulkhead_metamorphic;
pub mod circuit_breaker;
pub mod first_ok;
pub mod hedge;
pub mod join;
pub mod join_set;
pub mod laws;
pub mod map_reduce;
pub mod pipeline;
pub mod quorum;
pub mod race;
#[cfg(test)]
pub mod race_join_dist_metamorphic;
#[cfg(test)]
pub mod race_metamorphic;
pub mod rate_limit;
pub mod retry;
pub mod select;
pub mod stream_collect;
pub mod stream_control;
pub mod stream_send;
mod task_quorum;
pub mod timeout;
#[cfg(test)]
pub mod timeout_metamorphic;

pub use adaptive_hedge::PeakEwmaHedgeController;
pub use bracket::{BracketError, bracket, bracket_move, commit_section, try_commit_section};
#[cfg(feature = "full-runtime")]
pub use bracket::{BracketInError, bracket_in};
pub use bulkhead::{
    Bulkhead, BulkheadAcquireError, BulkheadError, BulkheadMetrics, BulkheadPermit, BulkheadPolicy,
    BulkheadPolicyBuilder, BulkheadRegistry, FullCallback,
};
pub use circuit_breaker::{
    CircuitBreaker, CircuitBreakerError, CircuitBreakerMetrics, CircuitBreakerPolicy,
    CircuitBreakerPolicyBuilder, FailurePredicate, Permit, SlidingWindowConfig, State,
    StateChangeCallback,
};
pub use first_ok::{
    FirstOk, FirstOkError, FirstOkFailure, FirstOkResult, FirstOkSuccess, first_ok_outcomes,
    first_ok_to_result,
};
pub use hedge::{
    AdaptiveHedgePolicy, Hedge, HedgeConfig, HedgeError, HedgeFuture, HedgeResult, HedgeWinner,
    hedge, hedge_outcomes, hedge_to_result,
};
pub use join::{
    Join, Join2Result, JoinAll, JoinAllError, JoinAllResult, JoinError, aggregate_outcomes,
    join_all_outcomes, join_all_to_result, join2_outcomes, join2_to_result, make_join_all_result,
};
pub use join_set::{JoinSet, JoinSummary};
pub use map_reduce::{
    MapReduce, MapReduceError, MapReduceExecution, MapReduceExecutionError, MapReduceLimits,
    MapReduceResult, MapReduceStopCause, ScopedMapReduceClose, ScopedMapReduceError,
    ScopedMapReduceExecution, execute_map_reduce, execute_map_reduce_scoped,
    execute_map_reduce_stream, execute_map_reduce_stream_scoped, make_map_reduce_result,
    map_reduce_outcomes, map_reduce_to_result, reduce_successes,
};
pub use pipeline::{
    FailedStage, Pipeline, PipelineConfig, PipelineError, PipelineExecution,
    PipelineExecutionConfig, PipelineExecutionError, PipelineExecutionReport,
    PipelineExecutionSummary, PipelineResult, ScopedPipelineClose, ScopedPipelineExecution,
    ScopedPipelineExecutionError, ScopedPipelineExecutionReport, pipeline_n_outcomes,
    pipeline_to_result, pipeline_with_final, pipeline2_outcomes, pipeline3_outcomes,
    stage_outcome_to_result,
};
pub use quorum::{
    Quorum, QuorumError, QuorumFailure, QuorumResult, quorum_achieved, quorum_outcomes,
    quorum_still_possible, quorum_to_result,
};
pub use race::{
    Cancel, PollingOrder, Race, Race2, Race2Result, Race3, Race4, RaceAll, RaceAllError,
    RaceAllResult, RaceError, RaceResult, RaceWinner, make_race_all_result, race_all_outcomes,
    race_all_to_result, race2_outcomes, race2_to_result,
};
pub use rate_limit::{
    ConfiguredRateLimitPermit, ConfiguredRateLimiter, FixedWindowRateLimitPermit,
    FixedWindowRateLimiter, RateLimitAcquireError, RateLimitAlgorithm, RateLimitError,
    RateLimitMetrics, RateLimitPolicy, RateLimitPolicyBuilder, RateLimitPolicyConflict,
    RateLimiter, RateLimiterRegistry, SlidingWindowRateLimitPermit, SlidingWindowRateLimiter,
    WaitStrategy,
};
pub use retry::{
    AlwaysRetry, NeverRetry, RateLimitedRetryPolicy, Retry, RetryBudget, RetryError, RetryFailure,
    RetryIf, RetryPolicy, RetryPredicate, RetryResult, RetryState, RetryTokenBucket,
    calculate_deadline as retry_deadline, calculate_delay, make_retry_result, retry,
    total_delay_budget,
};
pub use select::{
    Either, Select, SelectAll, SelectAllDrain, SelectAllDrainError, SelectAllDrainResult,
    SelectAllError, SelectError,
};
pub use stream_collect::{map_collect_concurrent, try_map_collect_concurrent};
pub use stream_control::try_for_each_concurrent_scoped_until;
pub use stream_send::{StreamSendError, try_map_send_concurrent_scoped};
pub use task_quorum::{TaskQuorumDecision, TaskQuorumMember, TaskQuorumPhase, TaskQuorumReport};
pub use timeout::{
    TimedError, TimedResult, Timeout, TimeoutConfig, TimeoutError, effective_deadline,
    make_timed_result,
};

#[cfg(test)]
#[path = "mod_termination_tally_tests_inline_tests.rs"]
mod termination_tally_tests;
