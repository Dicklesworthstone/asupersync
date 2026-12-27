#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::expect_fun_call,
    clippy::map_unwrap_or,
    clippy::cast_possible_wrap,
    clippy::future_not_send
)]
use super::*;

#[test]
fn conformance_harness_runs_all_tests() {
    let mut harness = GradedConformanceHarness::new();
    harness.run_all();

    // Should have results for all test cases
    assert_eq!(harness.results.len(), 8);

    // Generate matrix (should not panic)
    let matrix = harness.compliance_matrix();
    assert!(matrix.contains("Graded Types Conformance Matrix"));

    // Should categorize by requirement level
    let must_count = harness
        .results
        .iter()
        .filter(|r| r.level == RequirementLevel::Must)
        .count();
    assert!(must_count >= 5); // We have several MUST requirements
}

#[test]
fn individual_graded_test_runs() {
    // Verify each test function can run independently
    let result = test_commit_resolution_fulfillment();
    assert!(result.requirement_id == "GRAD-001");

    let result = test_abort_resolution_cancellation();
    assert!(result.requirement_id == "GRAD-002");

    // Should all have confidence > 0
    assert!(result.confidence > 0.0);
}

#[test]
fn the_report_says_what_the_compiler_decides_about_the_obligation_type() {
    use std::cell::Cell;
    use std::rc::Rc;

    // Types that break one requirement each: the same checks must fail for them.
    let clone = clone_unavailable(Bounds::<String>::CLONE);
    assert_eq!(clone.status, TestStatus::Fail);
    assert_eq!(clone.evidence, "GradedObligation: Clone = true");
    let neither = send_and_sync(Bounds::<Rc<()>>::SEND, Bounds::<Rc<()>>::SYNC);
    assert_eq!(neither.status, TestStatus::Fail);
    assert_eq!(
        neither.evidence,
        "GradedObligation: Send = false, Sync = false"
    );
    let not_shared = send_and_sync(Bounds::<Cell<()>>::SEND, Bounds::<Cell<()>>::SYNC);
    assert_eq!(not_shared.status, TestStatus::Fail);
    assert_eq!(
        not_shared.evidence,
        "GradedObligation: Send = true, Sync = false"
    );

    let mut harness = GradedConformanceHarness::new();
    harness.run_all();
    let evidence = |id| {
        let result = harness.results().iter().find(|r| r.requirement_id == id);
        let result = result.expect("a result for each requirement");
        assert_eq!(result.status, TestStatus::Pass, "{id}: {}", result.evidence);
        result.evidence.as_str()
    };
    assert_eq!(evidence("GRAD-006"), "GradedObligation: Clone = false");
    assert_eq!(
        evidence("GRAD-008"),
        "GradedObligation: Send = true, Sync = true"
    );
}
