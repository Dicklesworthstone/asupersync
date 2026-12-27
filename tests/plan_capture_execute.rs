//! Differential proof for tjrmwz.1: a captured plan executes *identically* to
//! the equivalent direct combinator nesting, for each law-sheet node kind.
//!
//! Ready fixtures run reactor-free under `futures_lite::future::block_on`.
//! Selection regressions use bounded manual polls and controlled readiness so
//! a forever-pending sibling fails an assertion instead of hanging the test.
//! Run with `--features test-internals` (for `Cx::for_testing`).

#![cfg(feature = "test-internals")]

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use asupersync::Cx;
use asupersync::plan::execute::{
    ExecPlan, NodeId, PlanCapture, PlanExecError, PlanValue, capture, capture_optimized,
    capture_optimized_with_policy,
};
use asupersync::plan::{PlanNode, RewritePolicy, RewriteRule};
use futures_lite::future::block_on;

struct LeafState {
    ready: Cell<bool>,
    polls: Cell<usize>,
    drops: Cell<usize>,
}

struct ObservedLeaf {
    value: u32,
    state: Rc<LeafState>,
    completed: bool,
}

impl Future for ObservedLeaf {
    type Output = u32;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u32> {
        let this = self.get_mut();
        assert!(!this.completed, "a completed leaf was polled again");
        this.state.polls.set(this.state.polls.get() + 1);
        if this.state.ready.get() {
            this.completed = true;
            Poll::Ready(this.value)
        } else {
            Poll::Pending
        }
    }
}

impl Drop for ObservedLeaf {
    fn drop(&mut self) {
        self.state.drops.set(self.state.drops.get() + 1);
    }
}

fn observed_leaf(value: u32, ready: bool) -> (ObservedLeaf, Rc<LeafState>) {
    let state = Rc::new(LeafState {
        ready: Cell::new(ready),
        polls: Cell::new(0),
        drops: Cell::new(0),
    });
    (
        ObservedLeaf {
            value,
            state: Rc::clone(&state),
            completed: false,
        },
        state,
    )
}

fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

// ---------------------------------------------------------------------------
// Per-kind capture == direct combinator (Acceptance Criteria 1)
// ---------------------------------------------------------------------------

#[test]
fn leaf_executes_to_scalar() {
    let cx = Cx::for_testing();
    let plan = capture(|p| p.leaf(async { 42u32 })).expect("valid");
    let got = block_on(plan.execute_scalar(&cx)).expect("ok");
    assert_eq!(got, 42);
}

#[test]
fn race_matches_direct_cx_race() {
    let cx = Cx::for_testing();

    let captured = block_on(
        capture(|p| {
            let a = p.leaf(async { 1u32 });
            let b = p.leaf(async { 2u32 });
            p.race([a, b])
        })
        .expect("valid")
        .execute_scalar(&cx),
    )
    .expect("ok");

    // Direct: the exact engine `Cx::race` drives (SelectAll), index 0 wins.
    let futs: Vec<Pin<Box<dyn Future<Output = u32> + Send>>> =
        vec![Box::pin(async { 1u32 }), Box::pin(async { 2u32 })];
    let direct: u32 = block_on(cx.race(futs)).expect("race ok");

    assert_eq!(captured, direct);
    assert_eq!(captured, 1);
}

#[test]
fn join_matches_direct_join_macro() {
    let cx = Cx::for_testing();

    let captured = block_on(
        capture(|p| {
            let a = p.leaf(async { 10u32 });
            let b = p.leaf(async { 20u32 });
            let c = p.leaf(async { 30u32 });
            p.join([a, b, c])
        })
        .expect("valid")
        .execute_all(&cx),
    )
    .expect("ok");

    // Direct: the `join!` macro — concurrent, input-order tuple.
    let (x, y, z) =
        block_on(async { asupersync::join!(async { 10u32 }, async { 20u32 }, async { 30u32 }) });

    assert_eq!(captured, vec![x, y, z]);
    assert_eq!(captured, vec![10, 20, 30]);
}

#[test]
fn timeout_success_matches_direct_time_timeout() {
    let cx = Cx::for_testing();
    let dur = Duration::from_secs(60);

    let captured = block_on(
        capture(|p| {
            let c = p.leaf(async { 7u32 });
            p.timeout(c, dur)
        })
        .expect("valid")
        .execute_scalar(&cx),
    )
    .expect("ok");

    // Direct: the same `crate::time::timeout` the interpreter reuses.
    let now = cx.now();
    let direct =
        block_on(asupersync::time::timeout(now, dur, async { 7u32 })).expect("not elapsed");

    assert_eq!(captured, direct);
    assert_eq!(captured, 7);
}

#[test]
fn first_ok_breaks_ready_ties_in_input_order() {
    let cx = Cx::for_testing();

    let captured = block_on(
        capture(|p| {
            let a = p.leaf(async { 0u32 }); // fails predicate
            let b = p.leaf(async { 5u32 }); // first success
            let c = p.leaf(async { 9u32 });
            p.first_ok([a, b, c], |v: &u32| *v > 0)
        })
        .expect("valid")
        .execute_scalar(&cx),
    )
    .expect("ok");

    assert_eq!(captured, 5);
}

#[test]
fn first_ok_exhausted_when_no_success() {
    let cx = Cx::for_testing();
    let plan = capture(|p| {
        let a = p.leaf(async { 0u32 });
        let b = p.leaf(async { 0u32 });
        p.first_ok([a, b], |v: &u32| *v > 0)
    })
    .expect("valid");
    let err = block_on(plan.execute(&cx)).expect_err("should fail");
    assert!(matches!(err, PlanExecError::FirstOkExhausted { .. }));
}

#[test]
fn quorum_stops_at_the_required_successes() {
    let cx = Cx::for_testing();

    let captured = block_on(
        capture(|p| {
            let positive_one = p.leaf(async { 1u32 });
            let zero_one = p.leaf(async { 0u32 });
            let positive_three = p.leaf(async { 3u32 });
            let zero_two = p.leaf(async { 0u32 });
            let positive_five = p.leaf(async { 5u32 });
            p.quorum(
                [
                    positive_one,
                    zero_one,
                    positive_three,
                    zero_two,
                    positive_five,
                ],
                2,
                |v: &u32| *v > 0,
            )
        })
        .expect("valid")
        .execute_all(&cx),
    )
    .expect("ok");

    assert_eq!(captured, vec![1, 3]);
}

#[test]
fn quorum_not_met_reports_shortfall() {
    let cx = Cx::for_testing();
    let plan = capture(|p| {
        let a = p.leaf(async { 1u32 });
        let b = p.leaf(async { 0u32 });
        let c = p.leaf(async { 0u32 });
        p.quorum([a, b, c], 2, |v: &u32| *v > 0)
    })
    .expect("valid");
    let err = block_on(plan.execute(&cx)).expect_err("should fail");
    assert!(matches!(
        err,
        PlanExecError::QuorumNotMet {
            achieved: 1,
            required: 2,
            ..
        }
    ));
}

#[test]
fn first_ok_returns_a_ready_success_and_drops_a_parked_sibling_once() {
    let cx = Cx::for_testing();
    let (parked, parked_state) = observed_leaf(1, false);
    let (winner, winner_state) = observed_leaf(7, true);
    let plan = capture(|p| {
        let parked = p.leaf(parked);
        let winner = p.leaf(winner);
        p.first_ok([parked, winner], |value: &u32| *value > 0)
    })
    .expect("valid");
    let mut execution = Box::pin(plan.execute_scalar(&cx));

    assert_eq!(poll_once(execution.as_mut()), Poll::Ready(Ok(7)));
    assert_eq!(parked_state.polls.get(), 1, "the loser was actually parked");
    assert_eq!(winner_state.polls.get(), 1);
    assert_eq!(parked_state.drops.get(), 1);
    assert_eq!(winner_state.drops.get(), 1);
    drop(execution);
    assert_eq!(parked_state.drops.get(), 1);
    assert_eq!(winner_state.drops.get(), 1);
}

#[test]
fn first_ok_selects_completion_order_instead_of_waiting_for_input_order() {
    let cx = Cx::for_testing();
    let (earlier, earlier_state) = observed_leaf(3, false);
    let (later, later_state) = observed_leaf(9, false);
    let plan = capture(|p| {
        let earlier = p.leaf(earlier);
        let later = p.leaf(later);
        p.first_ok([earlier, later], |_: &u32| true)
    })
    .expect("valid");
    let mut execution = pin!(plan.execute_scalar(&cx));

    assert_eq!(poll_once(execution.as_mut()), Poll::Pending);
    later_state.ready.set(true);
    assert_eq!(poll_once(execution.as_mut()), Poll::Ready(Ok(9)));
    assert!(!earlier_state.ready.get());
    assert_eq!(earlier_state.drops.get(), 1);
    assert_eq!(later_state.drops.get(), 1);
}

#[test]
fn first_ok_does_not_repoll_or_reclassify_a_completed_failure() {
    let cx = Cx::for_testing();
    let (failed, failed_state) = observed_leaf(0, true);
    let (winner, winner_state) = observed_leaf(5, false);
    let classified = Arc::new(AtomicUsize::new(0));
    let classifier_count = Arc::clone(&classified);
    let plan = capture(|p| {
        let failed = p.leaf(failed);
        let winner = p.leaf(winner);
        p.first_ok([failed, winner], move |value: &u32| {
            classifier_count.fetch_add(1, Ordering::Relaxed);
            *value > 0
        })
    })
    .expect("valid");
    let mut execution = pin!(plan.execute_scalar(&cx));

    assert_eq!(poll_once(execution.as_mut()), Poll::Pending);
    assert_eq!(
        classified.load(Ordering::Relaxed),
        1,
        "classification happens at completion"
    );
    assert_eq!(poll_once(execution.as_mut()), Poll::Pending);
    assert_eq!(classified.load(Ordering::Relaxed), 1);
    winner_state.ready.set(true);
    assert_eq!(poll_once(execution.as_mut()), Poll::Ready(Ok(5)));
    assert_eq!(classified.load(Ordering::Relaxed), 2);
    assert_eq!(failed_state.polls.get(), 1);
    assert_eq!(failed_state.drops.get(), 1);
    assert_eq!(winner_state.drops.get(), 1);
}

#[test]
fn quorum_returns_at_threshold_and_drops_unpolled_siblings_once() {
    let cx = Cx::for_testing();
    let (first, first_state) = observed_leaf(11, true);
    let (second, second_state) = observed_leaf(22, true);
    let (unused, unused_state) = observed_leaf(33, false);
    let plan = capture(|p| {
        let first = p.leaf(first);
        let second = p.leaf(second);
        let unused = p.leaf(unused);
        p.quorum([first, second, unused], 2, |_: &u32| true)
    })
    .expect("valid");
    let mut execution = Box::pin(plan.execute_all(&cx));

    assert_eq!(poll_once(execution.as_mut()), Poll::Ready(Ok(vec![11, 22])));
    assert_eq!(unused_state.polls.get(), 0, "the threshold stops new polls");
    for state in [&first_state, &second_state, &unused_state] {
        assert_eq!(state.drops.get(), 1);
    }
    drop(execution);
    for state in [&first_state, &second_state, &unused_state] {
        assert_eq!(state.drops.get(), 1);
    }
}

#[test]
fn quorum_preserves_input_order_for_winners_observed_in_different_polls() {
    let cx = Cx::for_testing();
    let (earlier, earlier_state) = observed_leaf(11, false);
    let (later, later_state) = observed_leaf(22, true);
    let (parked, parked_state) = observed_leaf(33, false);
    let plan = capture(|p| {
        let earlier = p.leaf(earlier);
        let later = p.leaf(later);
        let parked = p.leaf(parked);
        p.quorum([earlier, later, parked], 2, |_: &u32| true)
    })
    .expect("valid");
    let mut execution = pin!(plan.execute_all(&cx));

    assert_eq!(poll_once(execution.as_mut()), Poll::Pending);
    earlier_state.ready.set(true);
    assert_eq!(poll_once(execution.as_mut()), Poll::Ready(Ok(vec![11, 22])));
    assert_eq!(later_state.polls.get(), 1, "completed winner is not repolled");
    assert_eq!(parked_state.polls.get(), 1);
    for state in [&earlier_state, &later_state, &parked_state] {
        assert_eq!(state.drops.get(), 1);
    }
}

#[test]
fn quorum_reports_impossibility_without_waiting_for_a_parked_sibling() {
    let cx = Cx::for_testing();
    let (winner, winner_state) = observed_leaf(1, true);
    let (parked, parked_state) = observed_leaf(2, false);
    let (failure_a, failure_a_state) = observed_leaf(0, true);
    let (failure_b, failure_b_state) = observed_leaf(0, true);
    let mut builder = PlanCapture::new();
    let winner = builder.leaf(winner);
    let parked = builder.leaf(parked);
    let failure_a = builder.leaf(failure_a);
    let failure_b = builder.leaf(failure_b);
    let root = builder.quorum([winner, parked, failure_a, failure_b], 3, |value: &u32| {
        *value > 0
    });
    builder.set_root(root);
    let plan = builder.finish().expect("valid");
    let mut execution = pin!(plan.execute_all(&cx));

    assert_eq!(
        poll_once(execution.as_mut()),
        Poll::Ready(Err(PlanExecError::QuorumNotMet {
            node: root,
            achieved: 1,
            required: 3,
        }))
    );
    assert_eq!(parked_state.polls.get(), 1);
    for state in [
        &winner_state,
        &parked_state,
        &failure_a_state,
        &failure_b_state,
    ] {
        assert_eq!(state.drops.get(), 1);
    }
}

#[test]
fn selection_propagates_a_child_execution_error_without_waiting() {
    for quorum in [false, true] {
        let cx = Cx::for_testing();
        let (parked, parked_state) = observed_leaf(7, false);
        let mut builder = PlanCapture::new();
        let parked = builder.leaf(parked);
        let rejected = builder.leaf(async { 0u32 });
        let child = builder.first_ok([rejected], |_: &u32| false);
        let root = if quorum {
            builder.quorum([parked, child], 1, |_: &u32| true)
        } else {
            builder.first_ok([parked, child], |_: &u32| true)
        };
        builder.set_root(root);
        let plan = builder.finish().expect("valid");
        let mut execution = pin!(plan.execute(&cx));

        assert_eq!(
            poll_once(execution.as_mut()),
            Poll::Ready(Err(PlanExecError::FirstOkExhausted { node: child }))
        );
        assert_eq!(parked_state.polls.get(), 1);
        assert_eq!(parked_state.drops.get(), 1);
    }
}

#[test]
fn selection_rejects_aggregate_children_without_waiting() {
    for quorum in [false, true] {
        let cx = Cx::for_testing();
        let (parked, parked_state) = observed_leaf(7, false);
        let plan = capture(|p| {
            let parked = p.leaf(parked);
            let scalar = p.leaf(async { 11u32 });
            let aggregate = p.join([scalar]);
            if quorum {
                p.quorum([parked, aggregate], 1, |_: &u32| true)
            } else {
                p.first_ok([parked, aggregate], |_: &u32| true)
            }
        })
        .expect("valid tree, invalid execution shape");
        let mut execution = pin!(plan.execute(&cx));

        assert_eq!(
            poll_once(execution.as_mut()),
            Poll::Ready(Err(PlanExecError::UnexpectedShape))
        );
        assert_eq!(parked_state.polls.get(), 1);
        assert_eq!(parked_state.drops.get(), 1);
    }
}

#[test]
fn dropping_pending_selection_drops_every_retained_future_once() {
    for quorum in [false, true] {
        let cx = Cx::for_testing();
        let (first, first_state) = observed_leaf(1, false);
        let (second, second_state) = observed_leaf(2, false);
        let plan = capture(|p| {
            let first = p.leaf(first);
            let second = p.leaf(second);
            if quorum {
                p.quorum([first, second], 1, |_: &u32| true)
            } else {
                p.first_ok([first, second], |_: &u32| true)
            }
        })
        .expect("valid");
        let mut execution = Box::pin(plan.execute(&cx));

        assert_eq!(poll_once(execution.as_mut()), Poll::Pending);
        assert_eq!(first_state.drops.get(), 0);
        assert_eq!(second_state.drops.get(), 0);
        drop(execution);
        assert_eq!(first_state.drops.get(), 1);
        assert_eq!(second_state.drops.get(), 1);
    }
}

#[test]
fn optimized_selection_fallback_keeps_early_completion_semantics() {
    for quorum in [false, true] {
        let cx = Cx::for_testing();
        let (parked, parked_state) = observed_leaf(1, false);
        let mut execution = pin!(capture_optimized(&cx, |p| {
            let parked = p.leaf(parked);
            let winner = p.leaf(async { 7u32 });
            if quorum {
                p.quorum([parked, winner], 1, |_: &u32| true)
            } else {
                p.first_ok([parked, winner], |_: &u32| true)
            }
        }));
        let Poll::Ready(Ok(result)) = poll_once(execution.as_mut()) else {
            panic!("a selected result must not wait for the parked sibling");
        };
        let expected = if quorum {
            PlanValue::Vector(vec![7])
        } else {
            PlanValue::Scalar(7)
        };
        assert_eq!(result.value, expected);
        assert!(!result.rewritten);
        assert!(result.certificate.is_none());
        assert!(
            result
                .fallback_reason
                .expect("no-IR reason")
                .contains("no structural")
        );
        assert_eq!(parked_state.polls.get(), 1);
        assert_eq!(parked_state.drops.get(), 1);
    }
}

// ---------------------------------------------------------------------------
// Nested worked example: race(join(a, b), timeout(d, c))  (the bead's example)
// ---------------------------------------------------------------------------

#[test]
fn nested_race_of_join_and_timeout() {
    let cx = Cx::for_testing();
    let plan = capture(|p| {
        let left = p.leaf(async { 1u32 });
        let right = p.leaf(async { 2u32 });
        let joined = p.join([left, right]);
        let timed_leaf = p.leaf(async { 3u32 });
        let timed = p.timeout(timed_leaf, Duration::from_secs(60));
        p.race([joined, timed])
    })
    .expect("valid");

    // Both subtrees are ready; SelectAll polls index 0 (the join) first.
    let got = block_on(plan.execute(&cx)).expect("ok");
    assert_eq!(got, PlanValue::Vector(vec![1, 2]));
}

// ---------------------------------------------------------------------------
// Loser drain / cancellation: race drops losers without running them (AC2)
// ---------------------------------------------------------------------------

#[test]
fn race_drops_losers_without_completing_them() {
    let cx = Cx::for_testing();
    let loser_ran = Rc::new(Cell::new(false));
    let flag = loser_ran.clone();

    let plan = capture(move |p| {
        let winner = p.leaf(async { 0u32 });
        let loser = p.leaf(async move {
            // Only observed if the interpreter runs the loser to completion.
            flag.set(true);
            99u32
        });
        p.race([winner, loser])
    })
    .expect("valid");

    let got = block_on(plan.execute_scalar(&cx)).expect("ok");
    assert_eq!(got, 0);
    assert!(
        !loser_ran.get(),
        "loser future must be dropped (cancelled), not run to completion"
    );
}

// ---------------------------------------------------------------------------
// Structural re-emission for the rewrite engine (try_structure)
// ---------------------------------------------------------------------------

#[test]
fn try_structure_emits_plandag_for_core_kinds() {
    let plan = capture(|p| {
        let left = p.leaf(async { 1u32 });
        let right = p.leaf(async { 2u32 });
        let joined = p.join([left, right]);
        let timed_leaf = p.leaf(async { 3u32 });
        let timed = p.timeout(timed_leaf, Duration::from_secs(1));
        p.race([joined, timed])
    })
    .expect("valid");

    let dag = plan.try_structure().expect("core kinds are representable");
    assert_eq!(dag.node_count(), 6);
    assert!(matches!(
        dag.root().and_then(|id| dag.node(id)),
        Some(PlanNode::Race { .. })
    ));
    dag.validate().expect("emitted dag validates");
}

#[test]
fn try_structure_rejects_first_ok_and_quorum() {
    let first_ok_plan = capture(|p| {
        let a = p.leaf(async { 1u32 });
        let b = p.leaf(async { 2u32 });
        p.first_ok([a, b], |v: &u32| *v > 0)
    })
    .expect("valid");
    assert!(matches!(
        first_ok_plan.try_structure(),
        Err(PlanExecError::NotRepresentable { .. })
    ));

    let quorum_plan = capture(|p| {
        let a = p.leaf(async { 1u32 });
        let b = p.leaf(async { 2u32 });
        p.quorum([a, b], 1, |v: &u32| *v > 0)
    })
    .expect("valid");
    assert!(matches!(
        quorum_plan.try_structure(),
        Err(PlanExecError::NotRepresentable { .. })
    ));
}

// ---------------------------------------------------------------------------
// Capture-time validation (structural errors fail before execution)
// ---------------------------------------------------------------------------

#[test]
fn finish_requires_a_root() {
    let mut b: PlanCapture<u32> = PlanCapture::new();
    let _ = b.leaf(async { 1u32 });
    assert!(matches!(b.finish(), Err(PlanExecError::MissingRoot)));
}

#[test]
fn foreign_node_ids_cannot_create_self_cycles() {
    for kind in 0..5 {
        let mut foreign = PlanCapture::new();
        let foreign_id = foreign.leaf(async { 1u32 });
        let mut builder = PlanCapture::<u32>::new();
        let root = match kind {
            0 => builder.join([foreign_id]),
            1 => builder.race([foreign_id]),
            2 => builder.timeout(foreign_id, Duration::from_secs(1)),
            3 => builder.first_ok([foreign_id], |_: &u32| true),
            _ => builder.quorum([foreign_id], 1, |_: &u32| true),
        };
        assert_eq!(root, foreign_id, "the foreign index aliases its parent");
        builder.set_root(root);
        assert!(matches!(
            builder.finish(),
            Err(PlanExecError::MissingChild { parent, child })
                if parent == root && child == foreign_id
        ));
    }
}

#[test]
fn foreign_node_ids_cannot_create_multi_node_cycles() {
    let mut foreign = PlanCapture::new();
    let _ = foreign.leaf(async { 1u32 });
    let forward = foreign.leaf(async { 2u32 });
    let mut builder = PlanCapture::<u32>::new();
    let root = builder.join([forward]);
    let back_edge = builder.timeout(root, Duration::from_secs(1));
    assert_eq!(forward, back_edge, "both cycle nodes have one incoming edge");
    builder.set_root(root);
    assert!(matches!(
        builder.finish(),
        Err(PlanExecError::MissingChild { parent, child })
            if parent == root && child == forward
    ));
}

#[test]
fn forward_references_fail_before_polling_and_drop_owned_leaves_once() {
    let mut foreign = PlanCapture::new();
    let _ = foreign.leaf(async { 1u32 });
    let forward = foreign.leaf(async { 2u32 });
    let (leaf, state) = observed_leaf(7, true);
    let mut builder = PlanCapture::new();
    let root = builder.join([forward]);
    let appended = builder.leaf(leaf);
    assert_eq!(
        appended, forward,
        "the index is in range only after appending"
    );
    builder.set_root(root);
    assert!(matches!(
        builder.finish(),
        Err(PlanExecError::MissingChild { parent, child })
            if parent == root && child == forward
    ));
    assert_eq!(state.polls.get(), 0);
    assert_eq!(state.drops.get(), 1);
}

#[test]
fn an_earlier_root_with_an_unused_ancestor_still_executes() {
    let cx = Cx::for_testing();
    let mut builder = PlanCapture::new();
    let leaf = builder.leaf(async { 7u32 });
    let root = builder.join([leaf]);
    let _ = builder.timeout(root, Duration::from_secs(1));
    builder.set_root(root);
    let plan = builder.finish().expect("valid earlier root");
    plan.try_structure()
        .expect("finite structural traversal")
        .validate()
        .expect("valid emitted DAG");
    assert_eq!(block_on(plan.execute_all(&cx)), Ok(vec![7]));
}

#[test]
fn shared_child_is_rejected() {
    // `ExecPlan` cannot be `Debug` (it holds futures), so match instead of
    // `expect_err`.
    let result = capture(|p| {
        let a = p.leaf(async { 1u32 });
        p.join([a, a]) // one-shot leaf cannot be shared
    });
    assert!(matches!(result, Err(PlanExecError::SharedNode { .. })));
}

#[test]
fn empty_join_is_rejected() {
    let result = capture::<u32, _>(|p| p.join(Vec::<NodeId>::new()));
    assert!(matches!(result, Err(PlanExecError::EmptyChildren { .. })));
}

#[test]
fn invalid_quorum_threshold_is_rejected() {
    let result = capture(|p| {
        let a = p.leaf(async { 1u32 });
        let b = p.leaf(async { 2u32 });
        p.quorum([a, b], 3, |_: &u32| true) // 3 > 2 children
    });
    assert!(matches!(result, Err(PlanExecError::InvalidQuorum { .. })));
}

// ---------------------------------------------------------------------------
// Certified rewrite application (tjrmwz.2): capture_optimized fail-closed ladder
// ---------------------------------------------------------------------------

#[test]
fn capture_optimized_flattens_nested_join_with_certificate() {
    let cx = Cx::for_testing();
    // join(join(a, b), c) flattens to join(a, b, c) under conservative policy.
    let exec = block_on(capture_optimized(&cx, |p| {
        let a = p.leaf(async { 1u32 });
        let b = p.leaf(async { 2u32 });
        let inner = p.join([a, b]);
        let c = p.leaf(async { 3u32 });
        p.join([inner, c])
    }))
    .expect("ok");

    assert!(exec.rewritten, "nested join must flatten");
    assert!(exec.fired_rules.contains(&RewriteRule::JoinAssoc));
    let cert = exec.certificate.expect("representable plan -> certificate");
    assert!(!cert.is_identity(), "a rule fired, so not identity");
    assert!(exec.fallback_reason.is_none());
    // Outcome is identical to the unrewritten plan (the equivalence guarantee).
    assert_eq!(exec.value, PlanValue::Vector(vec![1, 2, 3]));
}

#[test]
fn capture_optimized_identity_runs_original_with_reason() {
    let cx = Cx::for_testing();
    // A flat join has nothing to rewrite: identity certificate, original runs.
    let exec = block_on(capture_optimized(&cx, |p| {
        let a = p.leaf(async { 1u32 });
        let b = p.leaf(async { 2u32 });
        p.join([a, b])
    }))
    .expect("ok");

    assert!(!exec.rewritten);
    assert!(exec.fired_rules.is_empty());
    assert!(exec.certificate.expect("representable").is_identity());
    assert!(exec.fallback_reason.is_some());
    assert_eq!(exec.value, PlanValue::Vector(vec![1, 2]));
}

#[test]
fn capture_optimized_first_ok_runs_directly_no_ir() {
    let cx = Cx::for_testing();
    let exec = block_on(capture_optimized(&cx, |p| {
        let a = p.leaf(async { 0u32 });
        let b = p.leaf(async { 7u32 });
        p.first_ok([a, b], |v: &u32| *v > 0)
    }))
    .expect("ok");

    assert!(!exec.rewritten);
    assert!(exec.certificate.is_none(), "first_ok has no structural IR");
    assert_eq!(exec.value, PlanValue::Scalar(7));
    assert!(exec.fallback_reason.unwrap().contains("first_ok"));
}

#[test]
fn capture_optimized_outcome_matches_unoptimized() {
    let cx = Cx::for_testing();
    // Retaining race(race(a, b), c) preserves each race's polling cursor.
    let optimized = block_on(capture_optimized(&cx, |p| {
        let a = p.leaf(async { 1u32 });
        let b = p.leaf(async { 2u32 });
        let inner = p.race([a, b]);
        let c = p.leaf(async { 3u32 });
        p.race([inner, c])
    }))
    .expect("ok");

    let direct = block_on(
        capture(|p| {
            let a = p.leaf(async { 1u32 });
            let b = p.leaf(async { 2u32 });
            let inner = p.race([a, b]);
            let c = p.leaf(async { 3u32 });
            p.race([inner, c])
        })
        .expect("valid")
        .execute(&cx),
    )
    .expect("ok");

    assert_eq!(optimized.value, direct);
    assert_eq!(optimized.value, PlanValue::Scalar(1));
    assert!(!optimized.rewritten);
    assert!(optimized.fired_rules.is_empty());
    assert!(
        optimized
            .certificate
            .as_ref()
            .expect("nested races remain representable")
            .is_identity()
    );
}

// ---------------------------------------------------------------------------
// Explicit shared leaves: one producer, cloned results, and private DAG edges.
// br-asupersync-plan-rewrites-runtime-tjrmwz
// ---------------------------------------------------------------------------

#[test]
fn shared_leaf_reuses_one_producer_and_one_structural_node() {
    let cx = Cx::for_testing();
    let (source, state) = observed_leaf(7, true);
    let plan = capture(|p| {
        let shared = p.labeled_shared_leaf("one producer", source);
        p.join([shared, shared, shared])
    })
    .expect("explicit sharing is valid");
    assert_eq!(plan.node_count(), 2);
    let dag = plan.try_structure().expect("shared leaves have structural IR");
    assert_eq!(dag.node_count(), 2);
    let Some(PlanNode::Join { children }) = dag.root().and_then(|root| dag.node(root)) else {
        panic!("expected root join");
    };
    assert_eq!(children.len(), 3);
    assert!(children.iter().all(|child| *child == children[0]));
    assert!(matches!(
        dag.node(children[0]),
        Some(PlanNode::Leaf { label }) if label == "one producer"
    ));
    dag.validate().expect("shared leaf DAG validates");

    let mut execution = Box::pin(plan.execute_all(&cx));
    assert_eq!(
        poll_once(execution.as_mut()),
        Poll::Ready(Ok(vec![7, 7, 7]))
    );
    assert_eq!(state.polls.get(), 1);
    assert_eq!(state.drops.get(), 1);
    drop(execution);
    assert_eq!(state.drops.get(), 1);
}

#[test]
fn shared_leaf_accepts_borrowed_non_send_outputs() {
    let cx = Cx::for_testing();
    let text = String::from("borrowed");
    let local = Rc::new(7);
    let plan = capture(|p| {
        let shared = p.shared_leaf(async {
            assert_eq!(*local, 7);
            text.as_str()
        });
        p.join([shared, shared])
    })
    .expect("borrowed local producer");
    assert_eq!(
        block_on(plan.execute_all(&cx)),
        Ok(vec![text.as_str(), text.as_str()])
    );
}

#[test]
fn ordinary_capture_still_accepts_non_clone_outputs_and_shorter_lifetimes() {
    struct NonClone(u32);

    fn shorten_builder<'a>(builder: PlanCapture<'static, u32>) -> PlanCapture<'a, u32> {
        builder
    }

    fn shorten_plan<'a>(plan: ExecPlan<'static, u32>) -> ExecPlan<'a, u32> {
        plan
    }

    let cx = Cx::for_testing();
    let plan = capture(|p| p.leaf(async { NonClone(11) })).expect("ordinary leaf");
    let output = block_on(plan.execute_scalar(&cx)).expect("ordinary execution");
    assert_eq!(output.0, 11);

    let mut builder: PlanCapture<'static, u32> = PlanCapture::new();
    let root = builder.leaf(async { 13 });
    builder.set_root(root);
    let plan = shorten_builder(builder).finish().expect("valid");
    let plan = shorten_plan(plan);
    assert_eq!(block_on(plan.execute_scalar(&cx)), Ok(13));
}

#[test]
fn shared_leaf_does_not_make_interior_nodes_shareable() {
    let result = capture(|p| {
        let shared = p.shared_leaf(async { 1u32 });
        let branch = p.join([shared]);
        p.join([branch, branch])
    });
    assert!(matches!(result, Err(PlanExecError::SharedNode { .. })));
}

#[test]
fn unused_and_unpolled_shared_producers_are_dropped_without_running() {
    for optimized in [false, true] {
        for reachable in [false, true] {
            let cx = Cx::for_testing();
            let (source, state) = observed_leaf(7, false);
            let build = move |p: &mut PlanCapture<'_, u32>| {
                let shared = p.shared_leaf(source);
                let winner = p.leaf(async { 1 });
                if reachable {
                    let unused_branch = p.join([shared, shared]);
                    p.race([winner, unused_branch])
                } else {
                    winner
                }
            };
            let value = if optimized {
                block_on(capture_optimized(&cx, build)).expect("optimized").value
            } else {
                block_on(capture(build).expect("captured").execute(&cx)).expect("direct")
            };
            assert_eq!(value, PlanValue::Scalar(1));
            assert_eq!(state.polls.get(), 0);
            assert_eq!(state.drops.get(), 1);
        }
    }
}

#[test]
fn dropping_one_shared_branch_keeps_the_pending_producer_for_a_survivor() {
    for optimized in [false, true] {
        let cx = Cx::for_testing();
        let (source, state) = observed_leaf(7, false);
        let build = move |p: &mut PlanCapture<'_, u32>| {
            let shared = p.shared_leaf(source);
            let winner = p.leaf(async { 0 });
            let race = p.race([shared, winner]);
            p.join([race, shared])
        };
        let mut execution = std::pin::pin!(async {
            if optimized {
                capture_optimized(&cx, build).await.map(|result| result.value)
            } else {
                capture(build)?.execute(&cx).await
            }
        });
        assert_eq!(poll_once(execution.as_mut()), Poll::Pending);
        assert_eq!(state.polls.get(), 2);
        assert_eq!(state.drops.get(), 0, "the remaining branch owns the producer");

        state.ready.set(true);
        assert_eq!(
            poll_once(execution.as_mut()),
            Poll::Ready(Ok(PlanValue::Vector(vec![0, 7])))
        );
        assert_eq!(state.polls.get(), 3);
        assert_eq!(state.drops.get(), 1);
    }
}

#[test]
fn dropping_the_final_shared_branch_releases_source_before_other_work_finishes() {
    for optimized in [false, true] {
        let cx = Cx::for_testing();
        let (source, state) = observed_leaf(7, false);
        let (parked, parked_state) = observed_leaf(9, false);
        let build = move |p: &mut PlanCapture<'_, u32>| {
            let shared = p.shared_leaf(source);
            let shared_branch = p.join([shared, shared]);
            let winner = p.leaf(async { 0 });
            let race = p.race([shared_branch, winner]);
            let parked = p.leaf(parked);
            p.join([race, parked])
        };
        let mut execution = Box::pin(async {
            if optimized {
                capture_optimized(&cx, build).await.map(|result| result.value)
            } else {
                capture(build)?.execute(&cx).await
            }
        });
        assert_eq!(poll_once(execution.as_mut()), Poll::Pending);
        assert_eq!(state.polls.get(), 2);
        assert_eq!(
            state.drops.get(),
            1,
            "no retained template may keep the abandoned producer alive"
        );
        assert_eq!(parked_state.drops.get(), 0);
        drop(execution);
        assert_eq!(state.drops.get(), 1);
        assert_eq!(parked_state.drops.get(), 1);
    }
}

#[test]
fn dropping_a_pending_shared_execution_releases_the_producer_once() {
    for optimized in [false, true] {
        let cx = Cx::for_testing();
        let (source, state) = observed_leaf(7, false);
        let build = move |p: &mut PlanCapture<'_, u32>| {
            let shared = p.shared_leaf(source);
            p.join([shared, shared])
        };
        let mut execution = Box::pin(async {
            if optimized {
                capture_optimized(&cx, build).await.map(|result| result.value)
            } else {
                capture(build)?.execute(&cx).await
            }
        });
        assert_eq!(poll_once(execution.as_mut()), Poll::Pending);
        assert_eq!(state.polls.get(), 2);
        assert_eq!(state.drops.get(), 0);
        drop(execution);
        assert_eq!(state.drops.get(), 1);
    }
}

#[derive(Default)]
struct SharedWakeCounter(AtomicUsize);

impl Wake for SharedWakeCounter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct RememberingLeaf {
    inner: ObservedLeaf,
    registered: Rc<RefCell<Option<Waker>>>,
}

impl Future for RememberingLeaf {
    type Output = u32;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u32> {
        let this = self.get_mut();
        let waker = cx.waker().clone();
        let retired = this.registered.replace(Some(waker));
        drop(retired);
        Pin::new(&mut this.inner).poll(cx)
    }
}

#[test]
fn a_surviving_shared_reference_registers_the_latest_execution_waker() {
    let cx = Cx::for_testing();
    let (inner, state) = observed_leaf(7, false);
    let registered = Rc::new(RefCell::new(None));
    let source = RememberingLeaf {
        inner,
        registered: Rc::clone(&registered),
    };
    let plan = capture(|p| {
        let shared = p.shared_leaf(source);
        let winner = p.leaf(async { 0 });
        let race = p.race([shared, winner]);
        p.join([race, shared])
    })
    .expect("valid");
    let first = Arc::new(SharedWakeCounter::default());
    let second = Arc::new(SharedWakeCounter::default());
    let first_waker = Waker::from(Arc::clone(&first));
    let second_waker = Waker::from(Arc::clone(&second));
    let mut execution = std::pin::pin!(plan.execute_all(&cx));
    assert_eq!(
        execution.as_mut().poll(&mut Context::from_waker(&first_waker)),
        Poll::Pending
    );
    assert_eq!(
        execution.as_mut().poll(&mut Context::from_waker(&second_waker)),
        Poll::Pending
    );
    state.ready.set(true);
    registered.borrow_mut().take().expect("registered producer").wake();
    assert_eq!(first.0.load(Ordering::Relaxed), 0);
    assert_eq!(second.0.load(Ordering::Relaxed), 1);
    assert_eq!(
        execution.as_mut().poll(&mut Context::from_waker(&second_waker)),
        Poll::Ready(Ok(vec![0, 7]))
    );
    assert_eq!(state.drops.get(), 1);
}

#[test]
fn publishing_a_shared_result_wakes_an_earlier_pending_reference() {
    let cx = Cx::for_testing();
    let (mut source, state) = observed_leaf(7, false);
    let readiness = Rc::clone(&state);
    let plan = capture(|p| {
        let shared = p.shared_leaf(std::future::poll_fn(move |task_cx| {
            // Model readiness changing between two references in one traversal.
            // No external notification is needed to make the second poll ready.
            if readiness.polls.get() == 1 {
                readiness.ready.set(true);
            }
            Pin::new(&mut source).poll(task_cx)
        }));
        p.join([shared, shared])
    })
    .expect("valid");
    let counter = Arc::new(SharedWakeCounter::default());
    let waker = Waker::from(Arc::clone(&counter));
    let mut execution = std::pin::pin!(plan.execute_all(&cx));

    assert_eq!(
        execution.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Pending
    );
    assert_eq!(state.polls.get(), 2);
    assert_eq!(state.drops.get(), 1);
    assert!(
        counter.0.load(Ordering::Relaxed) > 0,
        "publishing the cache must schedule the earlier Pending reference"
    );
    assert_eq!(
        execution.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Ready(Ok(vec![7, 7]))
    );
    assert_eq!(state.polls.get(), 2, "the completed producer is not repolled");
}

struct CountedSharedValue {
    value: u32,
    clones: Rc<Cell<usize>>,
}

impl Clone for CountedSharedValue {
    fn clone(&self) -> Self {
        self.clones.set(self.clones.get() + 1);
        Self {
            value: self.value,
            clones: Rc::clone(&self.clones),
        }
    }
}

#[test]
fn shared_join_association_preserves_values_and_clone_multiplicity() {
    for optimized in [false, true] {
        let cx = Cx::for_testing();
        let clones = Rc::new(Cell::new(0));
        let shared_clones = Rc::clone(&clones);
        let ordinary_clones = Rc::clone(&clones);
        let (source, state) = observed_leaf(7, true);
        let build = move |p: &mut PlanCapture<'_, CountedSharedValue>| {
            let shared = p.shared_leaf(async move {
                CountedSharedValue {
                    value: source.await,
                    clones: shared_clones,
                }
            });
            let ordinary = p.leaf(async move {
                CountedSharedValue {
                    value: 9,
                    clones: ordinary_clones,
                }
            });
            let nested = p.join([shared, ordinary]);
            p.join([shared, nested])
        };
        let value = if optimized {
            let result = block_on(capture_optimized(&cx, build)).expect("optimized");
            assert!(result.rewritten, "shared leaves still permit safe JoinAssoc");
            assert!(result.fired_rules.contains(&RewriteRule::JoinAssoc));
            result.value
        } else {
            block_on(capture(build).expect("captured").execute(&cx)).expect("direct")
        };
        let values = value.into_vector().expect("join output");
        assert_eq!(
            values.iter().map(|value| value.value).collect::<Vec<_>>(),
            vec![7, 7, 9]
        );
        assert_eq!(clones.get(), 2, "one result clone per shared reference");
        assert_eq!(state.polls.get(), 1);
        assert_eq!(state.drops.get(), 1);
    }
}

#[test]
fn pending_shared_race_preserves_winner_and_lifecycle_under_every_capture_policy() {
    for mode in 0..3 {
        let cx = Cx::for_testing();
        let (source, source_state) = observed_leaf(1, false);
        let (left, left_state) = observed_leaf(10, true);
        let (right, right_state) = observed_leaf(20, true);
        let build = move |p: &mut PlanCapture<'_, u32>| {
            let shared = p.shared_leaf(source);
            let left = p.leaf(left);
            let right = p.leaf(right);
            let left_join = p.join([shared, left]);
            let right_join = p.join([shared, right]);
            p.race([left_join, right_join])
        };
        let mut execution = std::pin::pin!(async {
            if mode == 0 {
                capture(build)?.execute(&cx).await
            } else {
                let policy = if mode == 1 {
                    RewritePolicy::conservative()
                } else {
                    RewritePolicy::assume_all()
                };
                let result = capture_optimized_with_policy(&cx, build, policy).await?;
                assert!(!result.rewritten);
                assert!(!result.fired_rules.contains(&RewriteRule::DedupRaceJoin));
                assert!(result.certificate.expect("shared structural IR").is_identity());
                Ok(result.value)
            }
        });
        assert_eq!(poll_once(execution.as_mut()), Poll::Pending);
        assert_eq!(source_state.polls.get(), 2);
        assert_eq!(source_state.drops.get(), 0);

        // The original outer race now starts with its second branch. Factoring
        // shared outside the race would already have selected the first branch.
        source_state.ready.set(true);
        assert_eq!(
            poll_once(execution.as_mut()),
            Poll::Ready(Ok(PlanValue::Vector(vec![1, 20])))
        );
        assert_eq!(source_state.polls.get(), 3);
        assert_eq!(left_state.polls.get(), 1);
        assert_eq!(right_state.polls.get(), 1);
        for state in [&source_state, &left_state, &right_state] {
            assert_eq!(state.drops.get(), 1);
        }
    }
}

#[test]
fn shared_leaves_execute_through_selection_without_structural_ir() {
    for quorum in [false, true] {
        let cx = Cx::for_testing();
        let (source, state) = observed_leaf(7, true);
        let result = block_on(capture_optimized(&cx, |p| {
            let shared = p.shared_leaf(source);
            if quorum {
                p.quorum([shared, shared], 2, |_: &u32| true)
            } else {
                p.first_ok([shared, shared], |_: &u32| true)
            }
        }))
        .expect("selection fallback");
        let expected = if quorum {
            PlanValue::Vector(vec![7, 7])
        } else {
            PlanValue::Scalar(7)
        };
        assert_eq!(result.value, expected);
        assert!(result.certificate.is_none());
        assert_eq!(state.polls.get(), 1);
        assert_eq!(state.drops.get(), 1);
    }
}

// ---------------------------------------------------------------------------
// RaceAssoc is a structural law, not an execution-safe poll-order rewrite.
// ---------------------------------------------------------------------------

#[test]
fn pending_nested_races_keep_the_original_winner_under_every_capture_policy() {
    for mode in 0..3 {
        let cx = Cx::for_testing();
        let (a, a_state) = observed_leaf(1, false);
        let (b, b_state) = observed_leaf(2, false);
        let (c, c_state) = observed_leaf(3, false);
        let build = move |p: &mut PlanCapture<'_, u32>| {
            let a = p.leaf(a);
            let b = p.leaf(b);
            let inner = p.race([a, b]);
            let c = p.leaf(c);
            p.race([inner, c])
        };
        let mut execution = std::pin::pin!(async {
            if mode == 0 {
                capture(build)?.execute(&cx).await.map(|value| (value, None))
            } else {
                let policy = if mode == 1 {
                    RewritePolicy::conservative()
                } else {
                    RewritePolicy::assume_all()
                };
                let result = capture_optimized_with_policy(&cx, build, policy).await?;
                let identity = result.certificate.expect("race structural IR").is_identity();
                Ok((
                    result.value,
                    Some((result.rewritten, result.fired_rules, identity)),
                ))
            }
        });
        assert!(poll_once(execution.as_mut()).is_pending());
        for state in [&a_state, &b_state, &c_state] {
            assert_eq!(state.polls.get(), 1);
            assert_eq!(state.drops.get(), 0);
        }

        // Both races advanced their own cursor to index 1. The outer race
        // must now inspect c first; a flattened race would inspect b first.
        b_state.ready.set(true);
        c_state.ready.set(true);
        let Poll::Ready(Ok((value, report))) = poll_once(execution.as_mut()) else {
            panic!("the second poll must select the original outer-race winner");
        };
        assert_eq!(value, PlanValue::Scalar(3));
        if let Some((rewritten, fired_rules, identity)) = report {
            assert!(!rewritten);
            assert!(fired_rules.is_empty());
            assert!(identity);
        }
        assert_eq!(a_state.polls.get(), 1);
        assert_eq!(b_state.polls.get(), 1);
        assert_eq!(c_state.polls.get(), 2);
        for state in [&a_state, &b_state, &c_state] {
            assert_eq!(state.drops.get(), 1);
        }
    }
}

#[test]
fn pending_nested_shared_races_keep_the_original_winner_under_every_capture_policy() {
    for mode in 0..3 {
        let cx = Cx::for_testing();
        let (source, source_state) = observed_leaf(1, false);
        let (left, left_state) = observed_leaf(10, false);
        let (right, right_state) = observed_leaf(20, false);
        let build = move |p: &mut PlanCapture<'_, u32>| {
            let shared = p.shared_leaf(source);
            let left = p.leaf(left);
            let right = p.leaf(right);
            let left_race = p.race([shared, left]);
            let right_race = p.race([shared, right]);
            p.race([left_race, right_race])
        };
        let mut execution = std::pin::pin!(async {
            if mode == 0 {
                capture(build)?.execute(&cx).await.map(|value| (value, None))
            } else {
                let policy = if mode == 1 {
                    RewritePolicy::conservative()
                } else {
                    RewritePolicy::assume_all()
                };
                let result = capture_optimized_with_policy(&cx, build, policy).await?;
                let identity = result.certificate.expect("shared race IR").is_identity();
                Ok((
                    result.value,
                    Some((result.rewritten, result.fired_rules, identity)),
                ))
            }
        });
        assert!(poll_once(execution.as_mut()).is_pending());
        assert_eq!(source_state.polls.get(), 2);
        assert_eq!(source_state.drops.get(), 0);
        assert_eq!(left_state.polls.get(), 1);
        assert_eq!(right_state.polls.get(), 1);

        // Original: the second outer branch and its second child run first.
        // Flattened [shared, left, shared, right]: index 1 would choose left.
        left_state.ready.set(true);
        right_state.ready.set(true);
        let Poll::Ready(Ok((value, report))) = poll_once(execution.as_mut()) else {
            panic!("the second poll must select the original shared-race winner");
        };
        assert_eq!(value, PlanValue::Scalar(20));
        if let Some((rewritten, fired_rules, identity)) = report {
            assert!(!rewritten);
            assert!(fired_rules.is_empty());
            assert!(identity);
        }
        assert_eq!(source_state.polls.get(), 2);
        assert_eq!(left_state.polls.get(), 1);
        assert_eq!(right_state.polls.get(), 2);
        for state in [&source_state, &left_state, &right_state] {
            assert_eq!(state.drops.get(), 1);
        }
    }
}
