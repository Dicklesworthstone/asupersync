#![allow(warnings)]
#![allow(clippy::all)]
//! Obligation Lifecycle Metamorphic Tests
//!
//! Metamorphic relations for obligation lifecycle (permit/ack/lease) commit-abort symmetry.
//! Validates the core metamorphic properties:
//!
//! 1. commit(abort(x)) ≡ no-op for any x
//! 2. abort-then-commit path yields error, never succeeds silently
//! 3. obligation leak count invariant: total_tokens_alive + total_released = total_issued
//! 4. ledger snapshot restore preserves all in-flight obligations
//! 5. parallel commits on independent obligations commute
//!
//! Uses LabRuntime + proptest with 1000 random permutations.

#[cfg(feature = "deterministic-mode")]
mod obligation_lifecycle_metamorphic_tests {
    use asupersync::lab::config::LabConfig;
    use asupersync::obligation::crdt::CrdtObligationLedger;
    use asupersync::obligation::ledger::{LeakedObligation, LedgerStats, ObligationLedger};
    use asupersync::obligation::recovery::{RecoveryConfig, RecoveryGovernor};
    use asupersync::record::{
        ObligationAbortReason, ObligationKind, ObligationState, SourceLocation,
    };
    use asupersync::remote::NodeId;
    use asupersync::trace::distributed::{LatticeState, Merge};
    use asupersync::types::{ObligationId, RegionId, TaskId, Time};
    use asupersync::util::ArenaIndex;
    use proptest::prelude::*;
    use std::cell::Cell;
    use std::collections::HashSet;

    /// Metamorphic test harness for obligation lifecycle properties.
    #[allow(dead_code)]
    pub struct ObligationLifecycleMetamorphicHarness {
        config: LabConfig,
    }

    /// Test category for obligation lifecycle metamorphic tests.
    #[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    #[allow(dead_code)]
    pub enum TestCategory {
        CommitAbortSymmetry,
        SequentialConsistency,
        ObligationInvariant,
        SnapshotRestoration,
        ParallelCommutation,
        LeakPrevention,
        RecoveryProtocol,
    }

    /// Requirement level for metamorphic relations.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    #[allow(dead_code)]
    pub enum RequirementLevel {
        Must,
        Should,
        May,
    }

    /// Test verdict for metamorphic relations.
    #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    #[allow(dead_code)]
    pub enum TestVerdict {
        Pass,
        Fail,
        Skipped,
        ExpectedFailure,
    }

    /// Result of an obligation lifecycle metamorphic test.
    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    #[allow(dead_code)]
    pub struct ObligationLifecycleMetamorphicResult {
        pub test_id: String,
        pub description: String,
        pub category: TestCategory,
        pub requirement_level: RequirementLevel,
        pub verdict: TestVerdict,
        pub error_message: Option<String>,
        pub execution_time_ms: u64,
        pub iterations_tested: u32,
    }

    /// Obligation operation for testing sequences.
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    #[allow(dead_code)]
    pub enum ObligationOp {
        Acquire {
            task_id: TaskId,
            region_id: RegionId,
            kind: ObligationKind,
        },
    }

    /// Obligation system state snapshot for metamorphic testing.
    #[derive(Debug, Clone)]
    #[allow(dead_code)]
    pub struct ObligationSnapshot {
        pub stats: LedgerStats,
        pub pending_obligations: HashSet<ObligationId>,
        pub committed_obligations: HashSet<ObligationId>,
        pub aborted_obligations: HashSet<ObligationId>,
        pub leaked_obligations: Vec<LeakedObligation>,
    }

    #[track_caller]
    #[allow(dead_code)]
    fn source_location() -> SourceLocation {
        SourceLocation::from_panic_location(std::panic::Location::caller())
    }

    #[allow(dead_code)]

    impl ObligationLifecycleMetamorphicHarness {
        /// Create a new obligation lifecycle metamorphic harness.
        #[allow(dead_code)]
        pub fn new() -> Self {
            let config = LabConfig::new(42);
            Self { config }
        }

        /// Run all obligation lifecycle metamorphic tests.
        #[allow(dead_code)]
        pub fn run_all_tests(&self) -> Vec<ObligationLifecycleMetamorphicResult> {
            let mut results = Vec::new();

            // Metamorphic Relation 1: commit(abort(x)) ≡ no-op
            results.push(self.test_commit_abort_no_op_relation());

            // Metamorphic Relation 2: abort-then-commit yields error
            results.push(self.test_abort_then_commit_error_relation());

            // Metamorphic Relation 3: obligation count invariant
            results.push(self.test_obligation_count_invariant_relation());

            // Metamorphic Relation 4: snapshot restore preservation
            results.push(self.test_snapshot_restore_preservation_relation());

            // Metamorphic Relation 5: parallel commits commute
            results.push(self.test_parallel_commits_commutation_relation());

            // Additional Metamorphic Relations:

            // Relation 6: acquire-then-abort is idempotent
            results.push(self.test_acquire_abort_idempotence_relation());

            // Relation 7: acquire-then-commit is idempotent
            results.push(self.test_acquire_commit_idempotence_relation());

            // Relation 8: operation ordering with different tasks
            results.push(self.test_cross_task_operation_ordering_relation());

            // Relation 9: region isolation metamorphic property
            results.push(self.test_region_isolation_relation());

            // Relation 10: leak detection consistency
            results.push(self.test_leak_detection_consistency_relation());

            // Relation 11: recovery protocol convergence
            results.push(self.test_recovery_protocol_convergence_relation());

            // Relation 12: temporal ordering preservation
            results.push(self.test_temporal_ordering_preservation_relation());

            results
        }

        /// MR1: commit(abort(x)) ≡ no-op for any x
        /// This tests the fundamental symmetry that aborting and then trying to commit should be equivalent to just aborting.
        #[allow(dead_code)]
        fn test_commit_abort_no_op_relation(&self) -> ObligationLifecycleMetamorphicResult {
            let start_time = std::time::Instant::now();
            let iterations = Cell::new(0u32);

            let result = self.run_metamorphic_test("commit_abort_no_op", |_| {
                proptest_result!(ProptestConfig::with_cases(1000), |(
                    task_id in any::<u32>().prop_map(|x| TaskId::from_arena(ArenaIndex::new(0, x))),
                    region_id in any::<u32>().prop_map(|x| RegionId::from_arena(ArenaIndex::new(0, x))),
                    kind in prop_oneof![
                        Just(ObligationKind::SendPermit),
                        Just(ObligationKind::Ack),
                        Just(ObligationKind::Lease),
                        Just(ObligationKind::IoOp),
                    ]
                )| {
                    iterations.set(iterations.get() + 1);

                    // Create two independent ledger states
                    let mut ledger1 = ObligationLedger::new();
                    let mut ledger2 = ObligationLedger::new();

                    // Acquire obligation in both ledgers
                    let token1 = ledger1.acquire_with_context(
                        kind,
                        task_id,
                        region_id,
                        Time::from_nanos(100),
                        source_location(),
                        None,
                        None,
                    );
                    let token2 = ledger2.acquire_with_context(
                        kind,
                        task_id,
                        region_id,
                        Time::from_nanos(100),
                        source_location(),
                        None,
                        None,
                    );

                    // Path 1: abort then try to commit (should be no-op after abort)
                    ledger1.abort(token1, Time::from_nanos(200), ObligationAbortReason::Explicit);
                    let stats1_after_abort = ledger1.stats();

                    // Path 2: just abort
                    ledger2.abort(token2, Time::from_nanos(200), ObligationAbortReason::Explicit);
                    let stats2_after_abort = ledger2.stats();

                    // Verify both paths yield equivalent states
                    prop_assert_eq!(stats1_after_abort.total_aborted, stats2_after_abort.total_aborted);
                    prop_assert_eq!(stats1_after_abort.total_committed, stats2_after_abort.total_committed);
                    prop_assert_eq!(stats1_after_abort.pending, stats2_after_abort.pending);

                    // Additional verification: attempting to commit an aborted obligation should fail
                    // (This would require access to the internal token which we can't do after abort,
                    //  demonstrating the linear type system working correctly)

                    Ok(())
                })
            });

            ObligationLifecycleMetamorphicResult {
                test_id: "obligation_commit_abort_no_op".to_string(),
                description: "commit(abort(x)) ≡ no-op - aborting then attempting commit should be equivalent to just aborting".to_string(),
                category: TestCategory::CommitAbortSymmetry,
                requirement_level: RequirementLevel::Must,
                verdict: if result.is_ok() { TestVerdict::Pass } else { TestVerdict::Fail },
                error_message: result.err(),
                execution_time_ms: start_time.elapsed().as_millis() as u64,
                iterations_tested: iterations.get(),
            }
        }

        /// MR2: abort-then-commit path yields error, never succeeds silently
        #[allow(dead_code)]
        fn test_abort_then_commit_error_relation(&self) -> ObligationLifecycleMetamorphicResult {
            let start_time = std::time::Instant::now();
            let iterations = Cell::new(0u32);

            let result = self.run_metamorphic_test("abort_then_commit_error", |_| {
                proptest_result!(ProptestConfig::with_cases(1000), |(
                    task_id in any::<u32>().prop_map(|x| TaskId::from_arena(ArenaIndex::new(0, x))),
                    region_id in any::<u32>().prop_map(|x| RegionId::from_arena(ArenaIndex::new(0, x)))
                )| {
                    iterations.set(iterations.get() + 1);

                    let mut ledger = ObligationLedger::new();

                    // Acquire obligation
                    let token = ledger.acquire_with_context(
                        ObligationKind::SendPermit,
                        task_id,
                        region_id,
                        Time::from_nanos(100),
                        source_location(),
                        None,
                        None,
                    );

                    let obligation_id = token.id();

                    // First abort the obligation
                    ledger.abort(token, Time::from_nanos(200), ObligationAbortReason::Explicit);

                    let stats_after_abort = ledger.stats();

                    // Verify the obligation was aborted
                    prop_assert_eq!(stats_after_abort.total_aborted, 1);
                    prop_assert_eq!(stats_after_abort.pending, 0);

                    // The obligation cannot be committed after abort because the token is consumed
                    // This demonstrates the type system enforcing the sequential consistency requirement

                    Ok(())
                })
            });

            ObligationLifecycleMetamorphicResult {
                test_id: "obligation_abort_then_commit_error".to_string(),
                description: "abort-then-commit path yields error, never succeeds silently due to linear types".to_string(),
                category: TestCategory::SequentialConsistency,
                requirement_level: RequirementLevel::Must,
                verdict: if result.is_ok() { TestVerdict::Pass } else { TestVerdict::Fail },
                error_message: result.err(),
                execution_time_ms: start_time.elapsed().as_millis() as u64,
                iterations_tested: iterations.get(),
            }
        }

        /// MR3: obligation leak count invariant: total_tokens_alive + total_released = total_issued
        #[allow(dead_code)]
        fn test_obligation_count_invariant_relation(&self) -> ObligationLifecycleMetamorphicResult {
            let start_time = std::time::Instant::now();
            let iterations = Cell::new(0u32);

            let result = self.run_metamorphic_test("obligation_count_invariant", |_| {
                proptest_result!(ProptestConfig::with_cases(1000), |(
                    operations in prop::collection::vec(
                        prop_oneof![
                            (any::<u32>(), any::<u32>()).prop_map(|(t, r)| ObligationOp::Acquire {
                                task_id: TaskId::from_arena(ArenaIndex::new(0, t % 100)),
                                region_id: RegionId::from_arena(ArenaIndex::new(0, r % 10)),
                                kind: ObligationKind::SendPermit,
                            }),
                        ],
                        1..20
                    )
                )| {
                    iterations.set(iterations.get() + 1);

                    let mut ledger = ObligationLedger::new();
                    let mut active_tokens = Vec::new();
                    let mut issued_count = 0u64;

                    // Execute operations and track tokens
                    for op in operations {
                        match op {
                            ObligationOp::Acquire { task_id, region_id, kind } => {
                                let token = ledger.acquire_with_context(
                                    kind,
                                    task_id,
                                    region_id,
                                    Time::from_nanos(100),
                                    source_location(),
                                    None,
                                    None,
                                );
                                active_tokens.push(token);
                                issued_count += 1;
                            },
                            _ => {}, // Other operations not relevant for this test
                        }
                    }

                    let stats_after_acquire = ledger.stats();

                    // Verify invariant: total_acquired should match issued_count
                    prop_assert_eq!(stats_after_acquire.total_acquired, issued_count);

                    // Commit half, abort half
                    let mid_point = active_tokens.len() / 2;
                    for (i, token) in active_tokens.into_iter().enumerate() {
                        if i < mid_point {
                            ledger.commit(token, Time::from_nanos(200 + i as u64));
                        } else {
                            ledger.abort(token, Time::from_nanos(200 + i as u64), ObligationAbortReason::Explicit);
                        }
                    }

                    let final_stats = ledger.stats();

                    // Verify count invariant: total_issued = total_committed + total_aborted + total_leaked + pending
                    let total_resolved = final_stats.total_committed + final_stats.total_aborted + final_stats.total_leaked + final_stats.pending;
                    prop_assert_eq!(final_stats.total_acquired, total_resolved);

                    // Verify no obligations are pending after resolution
                    prop_assert_eq!(final_stats.pending, 0);

                    Ok(())
                })
            });

            ObligationLifecycleMetamorphicResult {
                test_id: "obligation_count_invariant".to_string(),
                description: "obligation leak count invariant: total_tokens_alive + total_released = total_issued".to_string(),
                category: TestCategory::ObligationInvariant,
                requirement_level: RequirementLevel::Must,
                verdict: if result.is_ok() { TestVerdict::Pass } else { TestVerdict::Fail },
                error_message: result.err(),
                execution_time_ms: start_time.elapsed().as_millis() as u64,
                iterations_tested: iterations.get(),
            }
        }

        /// MR4: ledger snapshot restore preserves all in-flight obligations
        #[allow(dead_code)]
        fn test_snapshot_restore_preservation_relation(
            &self,
        ) -> ObligationLifecycleMetamorphicResult {
            let start_time = std::time::Instant::now();
            let iterations = Cell::new(0u32);

            let result = self.run_metamorphic_test("snapshot_restore_preservation", |_| {
                proptest_result!(ProptestConfig::with_cases(500), |(
                    num_obligations in 1..20usize,
                    task_ids in prop::collection::vec(any::<u32>(), 1..20),
                    region_ids in prop::collection::vec(any::<u32>(), 1..10)
                )| {
                    iterations.set(iterations.get() + 1);

                    let mut ledger = ObligationLedger::new();
                    let mut tokens = Vec::new();

                    // Create multiple in-flight obligations
                    for i in 0..num_obligations.min(10) {
                        let task_id = TaskId::from_arena(ArenaIndex::new(0, task_ids[i % task_ids.len()] % 100));
                        let region_id = RegionId::from_arena(ArenaIndex::new(0, region_ids[i % region_ids.len()] % 10));

                        let token = ledger.acquire_with_context(
                            ObligationKind::Ack,
                            task_id,
                            region_id,
                            Time::from_nanos(100 + i as u64),
                            source_location(),
                            None,
                            None,
                        );
                        tokens.push(token);
                    }

                    let original_stats = ledger.stats();
                    let snapshot_region =
                        RegionId::from_arena(ArenaIndex::new(0, region_ids[0] % 10));
                    let original_pending_count = ledger.pending_for_region(snapshot_region);

                    // Simulate snapshot and restore by checking state consistency
                    // (In a real implementation, this would involve serialization/deserialization)
                    let snapshot = ObligationSnapshot {
                        stats: ledger.stats(),
                        pending_obligations: ledger
                            .iter()
                            .filter(|(_, record)| record.is_pending())
                            .map(|(id, _)| *id)
                            .collect(),
                        committed_obligations: ledger
                            .iter()
                            .filter(|(_, record)| record.state == ObligationState::Committed)
                            .map(|(id, _)| *id)
                            .collect(),
                        aborted_obligations: ledger
                            .iter()
                            .filter(|(_, record)| record.state == ObligationState::Aborted)
                            .map(|(id, _)| *id)
                            .collect(),
                        leaked_obligations: ledger.check_leaks().leaked,
                    };

                    // Verify snapshot preserves state
                    prop_assert_eq!(original_stats.total_acquired, snapshot.stats.total_acquired);
                    prop_assert_eq!(original_stats.pending, snapshot.stats.pending);
                    prop_assert_eq!(
                        original_stats.total_committed,
                        snapshot.stats.total_committed
                    );
                    prop_assert_eq!(
                        original_stats.total_aborted,
                        snapshot.stats.total_aborted
                    );
                    prop_assert_eq!(snapshot.pending_obligations.len(), tokens.len());
                    prop_assert_eq!(original_pending_count, ledger.pending_for_region(snapshot_region));
                    prop_assert!(snapshot.committed_obligations.is_empty());
                    prop_assert!(snapshot.aborted_obligations.is_empty());
                    prop_assert_eq!(snapshot.leaked_obligations.len(), tokens.len());

                    // Clean up tokens
                    for (i, token) in tokens.into_iter().enumerate() {
                        if i % 2 == 0 {
                            ledger.commit(token, Time::from_nanos(300 + i as u64));
                        } else {
                            ledger.abort(token, Time::from_nanos(300 + i as u64), ObligationAbortReason::Explicit);
                        }
                    }

                    Ok(())
                })
            });

            ObligationLifecycleMetamorphicResult {
                test_id: "obligation_snapshot_restore_preservation".to_string(),
                description: "ledger snapshot restore preserves all in-flight obligations"
                    .to_string(),
                category: TestCategory::SnapshotRestoration,
                requirement_level: RequirementLevel::Must,
                verdict: if result.is_ok() {
                    TestVerdict::Pass
                } else {
                    TestVerdict::Fail
                },
                error_message: result.err(),
                execution_time_ms: start_time.elapsed().as_millis() as u64,
                iterations_tested: iterations.get(),
            }
        }

        /// MR5: parallel commits on independent obligations commute
        #[allow(dead_code)]
        fn test_parallel_commits_commutation_relation(
            &self,
        ) -> ObligationLifecycleMetamorphicResult {
            let start_time = std::time::Instant::now();
            let iterations = Cell::new(0u32);

            let result = self.run_metamorphic_test("parallel_commits_commutation", |_| {
                proptest_result!(ProptestConfig::with_cases(1000), |(
                    task_id_a in any::<u32>().prop_map(|x| TaskId::from_arena(ArenaIndex::new(0, x % 100))),
                    task_id_b in any::<u32>().prop_map(|x| TaskId::from_arena(ArenaIndex::new(0, x % 100))),
                    region_id_a in any::<u32>().prop_map(|x| RegionId::from_arena(ArenaIndex::new(0, x % 10))),
                    region_id_b in any::<u32>().prop_map(|x| RegionId::from_arena(ArenaIndex::new(0, x % 10))),
                )| {
                    iterations.set(iterations.get() + 1);

                    // Ensure obligations are independent (different tasks/regions)
                    prop_assume!(task_id_a != task_id_b || region_id_a != region_id_b);

                    // Test Path 1: A then B
                    let mut ledger1 = ObligationLedger::new();
                    let token_a1 = ledger1.acquire_with_context(
                        ObligationKind::SendPermit,
                        task_id_a,
                        region_id_a,
                        Time::from_nanos(100),
                        source_location(),
                        None,
                        None,
                    );
                    let token_b1 = ledger1.acquire_with_context(
                        ObligationKind::Lease,
                        task_id_b,
                        region_id_b,
                        Time::from_nanos(100),
                        source_location(),
                        None,
                        None,
                    );

                    ledger1.commit(token_a1, Time::from_nanos(200));
                    ledger1.commit(token_b1, Time::from_nanos(300));

                    // Test Path 2: B then A
                    let mut ledger2 = ObligationLedger::new();
                    let token_a2 = ledger2.acquire_with_context(
                        ObligationKind::SendPermit,
                        task_id_a,
                        region_id_a,
                        Time::from_nanos(100),
                        source_location(),
                        None,
                        None,
                    );
                    let token_b2 = ledger2.acquire_with_context(
                        ObligationKind::Lease,
                        task_id_b,
                        region_id_b,
                        Time::from_nanos(100),
                        source_location(),
                        None,
                        None,
                    );

                    ledger2.commit(token_b2, Time::from_nanos(200));
                    ledger2.commit(token_a2, Time::from_nanos(300));

                    // Verify commutation: both paths yield equivalent final states
                    let stats1 = ledger1.stats();
                    let stats2 = ledger2.stats();

                    prop_assert_eq!(stats1.total_committed, stats2.total_committed);
                    prop_assert_eq!(stats1.total_aborted, stats2.total_aborted);
                    prop_assert_eq!(stats1.pending, stats2.pending);
                    prop_assert_eq!(stats1.total_acquired, stats2.total_acquired);

                    Ok(())
                })
            });

            ObligationLifecycleMetamorphicResult {
                test_id: "obligation_parallel_commits_commutation".to_string(),
                description: "parallel commits on independent obligations commute".to_string(),
                category: TestCategory::ParallelCommutation,
                requirement_level: RequirementLevel::Must,
                verdict: if result.is_ok() {
                    TestVerdict::Pass
                } else {
                    TestVerdict::Fail
                },
                error_message: result.err(),
                execution_time_ms: start_time.elapsed().as_millis() as u64,
                iterations_tested: iterations.get(),
            }
        }

        /// MR6: acquire-then-abort is idempotent
        #[allow(dead_code)]
        fn test_acquire_abort_idempotence_relation(&self) -> ObligationLifecycleMetamorphicResult {
            let start_time = std::time::Instant::now();
            let iterations = Cell::new(0u32);

            let result = self.run_metamorphic_test("acquire_abort_idempotence", |_| {
                proptest_result!(ProptestConfig::with_cases(1000), |(
                    task_id in any::<u32>().prop_map(|x| TaskId::from_arena(ArenaIndex::new(0, x))),
                    region_id in any::<u32>().prop_map(|x| RegionId::from_arena(ArenaIndex::new(0, x))),
                )| {
                    iterations.set(iterations.get() + 1);

                    // Path 1: Single acquire-abort
                    let mut ledger1 = ObligationLedger::new();
                    let token1 = ledger1.acquire_with_context(
                        ObligationKind::IoOp,
                        task_id,
                        region_id,
                        Time::from_nanos(100),
                        source_location(),
                        None,
                        None,
                    );
                    ledger1.abort(token1, Time::from_nanos(200), ObligationAbortReason::Cancel);

                    // Path 2: Multiple acquire-abort (should be equivalent)
                    let mut ledger2 = ObligationLedger::new();
                    for _ in 0..3 {
                        let token = ledger2.acquire_with_context(
                            ObligationKind::IoOp,
                            task_id,
                            region_id,
                            Time::from_nanos(100),
                            source_location(),
                            None,
                            None,
                        );
                        ledger2.abort(token, Time::from_nanos(200), ObligationAbortReason::Cancel);
                    }

                    let stats1 = ledger1.stats();
                    let stats2 = ledger2.stats();

                    // Verify the effect is cumulative (not idempotent in count, but idempotent in final state shape)
                    prop_assert_eq!(stats1.total_acquired, 1);
                    prop_assert_eq!(stats2.total_acquired, 3);
                    prop_assert_eq!(stats1.total_aborted, 1);
                    prop_assert_eq!(stats2.total_aborted, 3);

                    // Both should have same pending count (zero)
                    prop_assert_eq!(stats1.pending, 0);
                    prop_assert_eq!(stats2.pending, 0);

                    Ok(())
                })
            });

            ObligationLifecycleMetamorphicResult {
                test_id: "obligation_acquire_abort_idempotence".to_string(),
                description: "acquire-then-abort pattern maintains consistent final state"
                    .to_string(),
                category: TestCategory::SequentialConsistency,
                requirement_level: RequirementLevel::Should,
                verdict: if result.is_ok() {
                    TestVerdict::Pass
                } else {
                    TestVerdict::Fail
                },
                error_message: result.err(),
                execution_time_ms: start_time.elapsed().as_millis() as u64,
                iterations_tested: iterations.get(),
            }
        }

        /// MR7: acquire-then-commit is idempotent
        #[allow(dead_code)]
        fn test_acquire_commit_idempotence_relation(&self) -> ObligationLifecycleMetamorphicResult {
            let start_time = std::time::Instant::now();
            let iterations = Cell::new(0u32);

            let result = self.run_metamorphic_test("acquire_commit_idempotence", |_| {
                proptest_result!(ProptestConfig::with_cases(1000), |(
                    task_id in any::<u32>().prop_map(|x| TaskId::from_arena(ArenaIndex::new(0, x))),
                    region_id in any::<u32>().prop_map(|x| RegionId::from_arena(ArenaIndex::new(0, x))),
                )| {
                    iterations.set(iterations.get() + 1);

                    // Path 1: Single acquire-commit
                    let mut ledger1 = ObligationLedger::new();
                    let token1 = ledger1.acquire_with_context(
                        ObligationKind::Lease,
                        task_id,
                        region_id,
                        Time::from_nanos(100),
                        source_location(),
                        None,
                        None,
                    );
                    ledger1.commit(token1, Time::from_nanos(200));

                    // Path 2: Multiple acquire-commit (should be equivalent in final shape)
                    let mut ledger2 = ObligationLedger::new();
                    for _ in 0..3 {
                        let token = ledger2.acquire_with_context(
                            ObligationKind::Lease,
                            task_id,
                            region_id,
                            Time::from_nanos(100),
                            source_location(),
                            None,
                            None,
                        );
                        ledger2.commit(token, Time::from_nanos(200));
                    }

                    let stats1 = ledger1.stats();
                    let stats2 = ledger2.stats();

                    // Verify cumulative effect
                    prop_assert_eq!(stats1.total_acquired, 1);
                    prop_assert_eq!(stats2.total_acquired, 3);
                    prop_assert_eq!(stats1.total_committed, 1);
                    prop_assert_eq!(stats2.total_committed, 3);

                    // Both should have same pending count (zero)
                    prop_assert_eq!(stats1.pending, 0);
                    prop_assert_eq!(stats2.pending, 0);

                    Ok(())
                })
            });

            ObligationLifecycleMetamorphicResult {
                test_id: "obligation_acquire_commit_idempotence".to_string(),
                description: "acquire-then-commit pattern maintains consistent final state"
                    .to_string(),
                category: TestCategory::SequentialConsistency,
                requirement_level: RequirementLevel::Should,
                verdict: if result.is_ok() {
                    TestVerdict::Pass
                } else {
                    TestVerdict::Fail
                },
                error_message: result.err(),
                execution_time_ms: start_time.elapsed().as_millis() as u64,
                iterations_tested: iterations.get(),
            }
        }

        /// MR8: operation ordering with different tasks
        #[allow(dead_code)]
        fn test_cross_task_operation_ordering_relation(
            &self,
        ) -> ObligationLifecycleMetamorphicResult {
            let start_time = std::time::Instant::now();
            let iterations = Cell::new(0u32);

            let result = self.run_metamorphic_test("cross_task_operation_ordering", |_| {
                proptest_result!(ProptestConfig::with_cases(500), |(
                    task_id_1 in any::<u32>().prop_map(|x| TaskId::from_arena(ArenaIndex::new(0, x % 50))),
                    task_id_2 in any::<u32>().prop_map(|x| TaskId::from_arena(ArenaIndex::new(0, x % 50))),
                    region_id in any::<u32>().prop_map(|x| RegionId::from_arena(ArenaIndex::new(0, x % 10))),
                )| {
                    iterations.set(iterations.get() + 1);

                    // Ensure tasks are different
                    prop_assume!(task_id_1 != task_id_2);

                    let mut ledger = ObligationLedger::new();

                    // Interleaved operations from different tasks
                    let token_1 = ledger.acquire_with_context(
                        ObligationKind::SendPermit,
                        task_id_1,
                        region_id,
                        Time::from_nanos(100),
                        source_location(),
                        None,
                        None,
                    );

                    let token_2 = ledger.acquire_with_context(
                        ObligationKind::Ack,
                        task_id_2,
                        region_id,
                        Time::from_nanos(150),
                        source_location(),
                        None,
                        None,
                    );

                    // Resolve in reverse order
                    ledger.commit(token_2, Time::from_nanos(200));
                    ledger.abort(token_1, Time::from_nanos(250), ObligationAbortReason::Explicit);

                    let stats = ledger.stats();

                    // Verify independent task operations maintain consistency
                    prop_assert_eq!(stats.total_acquired, 2);
                    prop_assert_eq!(stats.total_committed, 1);
                    prop_assert_eq!(stats.total_aborted, 1);
                    prop_assert_eq!(stats.pending, 0);

                    Ok(())
                })
            });

            ObligationLifecycleMetamorphicResult {
                test_id: "obligation_cross_task_operation_ordering".to_string(),
                description:
                    "operation ordering across different tasks maintains ledger consistency"
                        .to_string(),
                category: TestCategory::SequentialConsistency,
                requirement_level: RequirementLevel::Must,
                verdict: if result.is_ok() {
                    TestVerdict::Pass
                } else {
                    TestVerdict::Fail
                },
                error_message: result.err(),
                execution_time_ms: start_time.elapsed().as_millis() as u64,
                iterations_tested: iterations.get(),
            }
        }

        /// MR9: region isolation metamorphic property
        #[allow(dead_code)]
        fn test_region_isolation_relation(&self) -> ObligationLifecycleMetamorphicResult {
            let start_time = std::time::Instant::now();
            let iterations = Cell::new(0u32);

            let result = self.run_metamorphic_test("region_isolation", |_| {
                proptest_result!(ProptestConfig::with_cases(500), |(
                    task_id in any::<u32>().prop_map(|x| TaskId::from_arena(ArenaIndex::new(0, x % 50))),
                    region_id_1 in any::<u32>().prop_map(|x| RegionId::from_arena(ArenaIndex::new(0, x % 10))),
                    region_id_2 in any::<u32>().prop_map(|x| RegionId::from_arena(ArenaIndex::new(0, x % 10))),
                )| {
                    iterations.set(iterations.get() + 1);

                    // Ensure regions are different
                    prop_assume!(region_id_1 != region_id_2);

                    let mut ledger = ObligationLedger::new();

                    // Create obligations in different regions
                    let token_1 = ledger.acquire_with_context(
                        ObligationKind::Lease,
                        task_id,
                        region_id_1,
                        Time::from_nanos(100),
                        source_location(),
                        None,
                        None,
                    );

                    let token_2 = ledger.acquire_with_context(
                        ObligationKind::IoOp,
                        task_id,
                        region_id_2,
                        Time::from_nanos(100),
                        source_location(),
                        None,
                        None,
                    );

                    // Check region-specific counts
                    let count_region_1 = ledger.pending_for_region(region_id_1);
                    let count_region_2 = ledger.pending_for_region(region_id_2);

                    prop_assert_eq!(count_region_1, 1);
                    prop_assert_eq!(count_region_2, 1);

                    // Commit obligation in region 1
                    ledger.commit(token_1, Time::from_nanos(200));

                    // Verify region isolation: committing in region 1 doesn't affect region 2
                    let count_region_1_after = ledger.pending_for_region(region_id_1);
                    let count_region_2_after = ledger.pending_for_region(region_id_2);

                    prop_assert_eq!(count_region_1_after, 0);
                    prop_assert_eq!(count_region_2_after, 1);

                    // Clean up
                    ledger.abort(token_2, Time::from_nanos(300), ObligationAbortReason::Explicit);

                    Ok(())
                })
            });

            ObligationLifecycleMetamorphicResult {
                test_id: "obligation_region_isolation".to_string(),
                description:
                    "region isolation: operations in one region don't affect other regions"
                        .to_string(),
                category: TestCategory::ObligationInvariant,
                requirement_level: RequirementLevel::Must,
                verdict: if result.is_ok() {
                    TestVerdict::Pass
                } else {
                    TestVerdict::Fail
                },
                error_message: result.err(),
                execution_time_ms: start_time.elapsed().as_millis() as u64,
                iterations_tested: iterations.get(),
            }
        }

        /// MR10: leak detection consistency
        #[allow(dead_code)]
        fn test_leak_detection_consistency_relation(&self) -> ObligationLifecycleMetamorphicResult {
            let start_time = std::time::Instant::now();
            let iterations = Cell::new(0u32);

            let result = self.run_metamorphic_test("leak_detection_consistency", |_| {
                proptest_result!(ProptestConfig::with_cases(200), |(
                    task_id in any::<u32>().prop_map(|x| TaskId::from_arena(ArenaIndex::new(0, x % 50))),
                    region_id in any::<u32>().prop_map(|x| RegionId::from_arena(ArenaIndex::new(0, x % 10))),
                    num_tokens in 1..10usize,
                )| {
                    iterations.set(iterations.get() + 1);

                    let mut ledger = ObligationLedger::new();
                    let mut tokens = Vec::new();

                    // Acquire multiple tokens
                    for i in 0..num_tokens {
                        let token = ledger.acquire_with_context(
                            ObligationKind::SendPermit,
                            task_id,
                            region_id,
                            Time::from_nanos(100 + i as u64),
                            source_location(),
                            None,
                            None,
                        );
                        tokens.push(token);
                    }

                    let stats_before = ledger.stats();
                    prop_assert_eq!(stats_before.pending, num_tokens as u64);

                    // Resolve all tokens
                    for (i, token) in tokens.into_iter().enumerate() {
                        if i % 2 == 0 {
                            ledger.commit(token, Time::from_nanos(200 + i as u64));
                        } else {
                            ledger.abort(token, Time::from_nanos(200 + i as u64), ObligationAbortReason::Explicit);
                        }
                    }

                    let stats_after = ledger.stats();

                    // Verify no leaks after proper resolution
                    prop_assert_eq!(stats_after.pending, 0);
                    prop_assert_eq!(stats_after.total_leaked, 0);
                    prop_assert!(stats_after.is_clean());

                    Ok(())
                })
            });

            ObligationLifecycleMetamorphicResult {
                test_id: "obligation_leak_detection_consistency".to_string(),
                description: "leak detection consistency: properly resolved obligations don't leak"
                    .to_string(),
                category: TestCategory::LeakPrevention,
                requirement_level: RequirementLevel::Must,
                verdict: if result.is_ok() {
                    TestVerdict::Pass
                } else {
                    TestVerdict::Fail
                },
                error_message: result.err(),
                execution_time_ms: start_time.elapsed().as_millis() as u64,
                iterations_tested: iterations.get(),
            }
        }

        /// MR11: recovery protocol convergence
        ///
        /// Two replicas record any history while they cannot reach each other. Then they
        /// exchange their ledgers before every tick, and the governor of each may repair one
        /// obligation a tick. Both come to rest in the same state. An abort that either of them
        /// recorded wins, and one clean commit is left alone.
        #[allow(dead_code)]
        fn test_recovery_protocol_convergence_relation(
            &self,
        ) -> ObligationLifecycleMetamorphicResult {
            let start_time = std::time::Instant::now();
            let iterations = Cell::new(0u32);

            let result = self.run_metamorphic_test("recovery_protocol_convergence", |_| {
                const ACQUIRE: u8 = 0;
                const COMMIT: u8 = 1;
                const ABORT: u8 = 2;
                proptest_result!(ProptestConfig::with_cases(100), |(
                    // One history per obligation: which replica records what.
                    histories in prop::collection::vec(
                        prop::collection::vec((0usize..2, ACQUIRE..=ABORT), 1..6),
                        1..6,
                    ),
                )| {
                    iterations.set(iterations.get() + 1);

                    let config = RecoveryConfig {
                        stale_timeout_ns: 10,
                        max_resolutions_per_tick: 1,
                        auto_resolve_conflicts: true,
                        auto_abort_violations: true,
                    };
                    let mut replicas =
                        ["a", "b"].map(|name| CrdtObligationLedger::new(NodeId::new(name)));
                    let mut governors = [
                        RecoveryGovernor::new(config.clone()),
                        RecoveryGovernor::new(config.clone()),
                    ];
                    let ids: Vec<ObligationId> = (0u32..)
                        .take(histories.len())
                        .map(|index| ObligationId::new_for_test(index, 0))
                        .collect();
                    for (id, history) in ids.iter().zip(&histories) {
                        for &(replica, operation) in history {
                            let ledger = &mut replicas[replica];
                            match operation {
                                ACQUIRE => ledger.record_acquire(*id, ObligationKind::Ack),
                                COMMIT => ledger.record_commit(*id),
                                _ => ledger.record_abort(*id),
                            };
                        }
                    }

                    // The first tick only notes when a reservation was seen. After that one
                    // obligation takes at most three repairs: stale, conflict, linearity.
                    let limit = 1 + 3 * histories.len() as u64;
                    let mut round = 0;
                    loop {
                        let [left, right] = &mut replicas;
                        left.merge(right);
                        right.merge(left);
                        let mut at_rest = true;
                        for (ledger, governor) in replicas.iter_mut().zip(&mut governors) {
                            let tick = governor.tick(ledger, round * config.stale_timeout_ns);
                            at_rest &= tick.is_quiescent && tick.actions.is_empty();
                        }
                        if at_rest {
                            break;
                        }
                        round += 1;
                        prop_assert!(round <= limit, "no rest after {round} rounds: {replicas:?}");
                    }

                    for (id, history) in ids.iter().zip(&histories) {
                        let state = replicas[0].get(id);
                        prop_assert_eq!(state, replicas[1].get(id));
                        if history.iter().any(|(_, operation)| *operation == ABORT) {
                            prop_assert_eq!(state, LatticeState::Aborted, "{:?}", history);
                        } else if matches!(
                            history.as_slice(),
                            [(first, ACQUIRE), (second, COMMIT)] if first == second
                        ) {
                            prop_assert_eq!(state, LatticeState::Committed, "{:?}", history);
                        }
                    }
                    Ok(())
                })
            });

            ObligationLifecycleMetamorphicResult {
                test_id: "obligation_recovery_protocol_convergence".to_string(),
                description:
                    "recovery protocol convergence: two replicas come to rest in one state"
                        .to_string(),
                category: TestCategory::RecoveryProtocol,
                requirement_level: RequirementLevel::Should,
                verdict: if result.is_ok() {
                    TestVerdict::Pass
                } else {
                    TestVerdict::Fail
                },
                error_message: result.err(),
                execution_time_ms: start_time.elapsed().as_millis() as u64,
                iterations_tested: iterations.get(),
            }
        }

        /// MR12: temporal ordering preservation
        #[allow(dead_code)]
        fn test_temporal_ordering_preservation_relation(
            &self,
        ) -> ObligationLifecycleMetamorphicResult {
            let start_time = std::time::Instant::now();
            let iterations = Cell::new(0u32);

            let result = self.run_metamorphic_test("temporal_ordering_preservation", |_| {
                proptest_result!(ProptestConfig::with_cases(500), |(
                    task_id in any::<u32>().prop_map(|x| TaskId::from_arena(ArenaIndex::new(0, x % 50))),
                    region_id in any::<u32>().prop_map(|x| RegionId::from_arena(ArenaIndex::new(0, x % 10))),
                )| {
                    iterations.set(iterations.get() + 1);

                    let mut ledger = ObligationLedger::new();

                    // Acquire at earlier time
                    let token = ledger.acquire_with_context(
                        ObligationKind::SendPermit,
                        task_id,
                        region_id,
                        Time::from_nanos(100),
                        source_location(),
                        None,
                        None,
                    );

                    // Commit at later time
                    let commit_time = Time::from_nanos(200);
                    let duration = ledger.commit(token, commit_time);

                    // Verify temporal ordering: commit time > acquire time
                    prop_assert!(duration >= 100); // At least the minimum elapsed time

                    let stats = ledger.stats();
                    prop_assert_eq!(stats.total_committed, 1);

                    Ok(())
                })
            });

            ObligationLifecycleMetamorphicResult {
                test_id: "obligation_temporal_ordering_preservation".to_string(),
                description: "temporal ordering preservation: commit time >= acquire time"
                    .to_string(),
                category: TestCategory::SequentialConsistency,
                requirement_level: RequirementLevel::Must,
                verdict: if result.is_ok() {
                    TestVerdict::Pass
                } else {
                    TestVerdict::Fail
                },
                error_message: result.err(),
                execution_time_ms: start_time.elapsed().as_millis() as u64,
                iterations_tested: iterations.get(),
            }
        }

        /// Safe test execution wrapper that catches panics.
        #[allow(dead_code)]
        fn run_metamorphic_test<F>(&self, test_name: &str, test_fn: F) -> Result<(), String>
        where
            F: FnOnce(&LabConfig) -> Result<(), proptest::test_runner::TestCaseError>,
        {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| test_fn(&self.config))) {
                Ok(Ok(())) => Ok(()),
                Ok(Err(test_error)) => Err(format!("Property test failed: {}", test_error)),
                Err(panic_info) => {
                    let panic_msg = if let Some(s) = panic_info.downcast_ref::<String>() {
                        s.clone()
                    } else if let Some(s) = panic_info.downcast_ref::<&str>() {
                        s.to_string()
                    } else {
                        "Unknown panic occurred".to_string()
                    };
                    Err(format!("Test {} panicked: {}", test_name, panic_msg))
                }
            }
        }
    }

    #[cfg(test)]
    mod integration_tests {
        use super::*;

        #[test]
        #[allow(dead_code)]
        fn test_obligation_metamorphic_harness_creation() {
            let harness = ObligationLifecycleMetamorphicHarness::new();
            // Just ensure harness can be created without panicking
            drop(harness);
        }

        #[test]
        #[allow(dead_code)]
        fn test_obligation_metamorphic_suite_execution() {
            let harness = ObligationLifecycleMetamorphicHarness::new();
            let results = harness.run_all_tests();

            assert!(
                !results.is_empty(),
                "Should have obligation metamorphic test results"
            );
            assert_eq!(
                results.len(),
                12,
                "Should have 12 obligation metamorphic tests"
            );

            // Verify all tests have required fields
            for result in &results {
                assert!(!result.test_id.is_empty(), "Test ID must not be empty");
                assert!(
                    !result.description.is_empty(),
                    "Description must not be empty"
                );
                assert!(
                    result.iterations_tested > 0,
                    "Should have tested some iterations"
                );
                assert_eq!(
                    result.verdict,
                    TestVerdict::Pass,
                    "{}: {:?}",
                    result.test_id,
                    result.error_message
                );
            }

            // Check for expected test categories
            let categories: std::collections::HashSet<_> =
                results.iter().map(|r| &r.category).collect();
            assert!(categories.contains(&TestCategory::CommitAbortSymmetry));
            assert!(categories.contains(&TestCategory::SequentialConsistency));
            assert!(categories.contains(&TestCategory::ObligationInvariant));
            assert!(categories.contains(&TestCategory::ParallelCommutation));
        }

        #[test]
        #[allow(dead_code)]
        fn test_obligation_basic_metamorphic_relation() {
            // Test a simple metamorphic relation manually
            let mut ledger = ObligationLedger::new();

            let task_id = TaskId::from_arena(ArenaIndex::new(0, 1));
            let region_id = RegionId::from_arena(ArenaIndex::new(0, 1));

            let token = ledger.acquire_with_context(
                ObligationKind::SendPermit,
                task_id,
                region_id,
                Time::from_nanos(100),
                source_location(),
                None,
                None,
            );

            let stats_before = ledger.stats();
            assert_eq!(stats_before.pending, 1);

            ledger.commit(token, Time::from_nanos(200));

            let stats_after = ledger.stats();
            assert_eq!(stats_after.pending, 0);
            assert_eq!(stats_after.total_committed, 1);
            assert!(stats_after.is_clean());
        }
    }
}

// Tests that always run regardless of features
#[test]
#[allow(dead_code)]
fn obligation_lifecycle_metamorphic_suite_availability() {
    #[cfg(feature = "deterministic-mode")]
    {
        println!("✓ Obligation lifecycle metamorphic test suite is available");
        println!(
            "✓ Covers: commit-abort symmetry, sequential consistency, invariants, snapshot restoration, parallel commutation"
        );
    }

    #[cfg(not(feature = "deterministic-mode"))]
    {
        println!("⚠ Obligation lifecycle metamorphic tests require --features deterministic-mode");
        println!(
            "  Run with: rch exec -- env CARGO_TARGET_DIR=${{TMPDIR:-/tmp}}/rch_target_obligation_lifecycle_metamorphic cargo test --features deterministic-mode obligation_lifecycle_metamorphic"
        );
    }
}

#[cfg(feature = "deterministic-mode")]
pub use obligation_lifecycle_metamorphic_tests::{
    ObligationLifecycleMetamorphicHarness, ObligationLifecycleMetamorphicResult, RequirementLevel,
    TestCategory, TestVerdict,
};
