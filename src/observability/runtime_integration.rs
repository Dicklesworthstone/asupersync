//! Runtime Integration for Cancellation Tracing
//!
//! This module provides integration points for the cancellation tracer with the
//! asupersync runtime. It shows how the tracer would be wired into the task and
//! region lifecycle to provide comprehensive cancellation monitoring.
//!
//! NOTE: This is a foundation module that will be fully activated when
//! asupersync-6r9mk9 (Cancel-Correctness Property Oracle) is completed.

use crate::observability::cancellation_tracer::{
    CancellationTraceId, CancellationTracer, CancellationTracerConfig, EntityType,
};
use crate::record::region::RegionState;
use crate::types::{CancelKind, CancelReason, RegionId, TaskId};
use crate::sync::pl::RwLock;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Integration hooks for cancellation tracing in the runtime.
#[derive(Debug)]
pub struct CancellationTracerIntegration {
    tracer: Arc<CancellationTracer>,
    /// Active traces by task ID.
    task_traces: Arc<RwLock<HashMap<TaskId, CancellationTraceId>>>,
    /// Active traces by region ID.
    region_traces: Arc<RwLock<HashMap<RegionId, CancellationTraceId>>>,
    /// Reference counts for active traces to avoid O(N) completion checks.
    trace_refs: Arc<RwLock<HashMap<CancellationTraceId, usize>>>,
}

impl CancellationTracerIntegration {
    /// Creates a new tracer integration with the given configuration.
    #[must_use]
    pub fn new(config: CancellationTracerConfig) -> Self {
        Self {
            tracer: Arc::new(CancellationTracer::new(config)),
            task_traces: Arc::new(RwLock::new(HashMap::new())),
            region_traces: Arc::new(RwLock::new(HashMap::new())),
            trace_refs: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Gets a reference to the underlying tracer.
    #[must_use]
    pub fn tracer(&self) -> &Arc<CancellationTracer> {
        &self.tracer
    }

    /// Called when a task cancellation is initiated.
    ///
    /// This should be called from TaskRecord::request_cancel_with_budget()
    /// when the state transitions to CancelRequested.
    pub fn on_task_cancel_initiated(
        &self,
        task_id: TaskId,
        cancel_reason: &CancelReason,
        cancel_kind: CancelKind,
        parent_task: Option<TaskId>,
    ) {
        // A repeated request, for example with a stronger reason, stays in the trace of the first.
        let tracked = self.task_traces.read().get(&task_id).copied();

        // Check if this is part of an existing trace
        let (trace_id, _is_new_trace) = if let Some(trace_id) = tracked {
            (trace_id, false)
        } else if let Some(parent) = parent_task {
            if let Some(&parent_trace_id) = self.task_traces.read().get(&parent) {
                (parent_trace_id, false)
            } else {
                let trace_id = self.tracer.start_trace(
                    format!("{task_id:?}"),
                    EntityType::Task,
                    cancel_reason,
                    cancel_kind,
                );
                (trace_id, true)
            }
        } else {
            let trace_id = self.tracer.start_trace(
                format!("{task_id:?}"),
                EntityType::Task,
                cancel_reason,
                cancel_kind,
            );
            (trace_id, true)
        };

        // Record the step
        let parent_entity = parent_task.map(|id| format!("{id:?}"));
        self.tracer.record_step(
            trace_id,
            format!("{task_id:?}"),
            EntityType::Task,
            cancel_reason,
            cancel_kind,
            "CancelRequested".to_string(),
            parent_entity,
            false, // Not yet completed
        );

        // Track the trace for this task
        if tracked.is_none() {
            self.task_traces.write().insert(task_id, trace_id);
            *self.trace_refs.write().entry(trace_id).or_insert(0) += 1;
        }
    }

    /// Called when a task acknowledges cancellation.
    ///
    /// This should be called from TaskRecord::acknowledge_cancel()
    /// when the state transitions to Cancelling.
    pub fn on_task_cancel_acknowledged(
        &self,
        task_id: TaskId,
        cancel_reason: &CancelReason,
        cancel_kind: CancelKind,
    ) {
        if let Some(&trace_id) = self.task_traces.read().get(&task_id) {
            self.tracer.record_step(
                trace_id,
                format!("{task_id:?}"),
                EntityType::Task,
                cancel_reason,
                cancel_kind,
                "Cancelling".to_string(),
                None,  // No parent for acknowledgment step
                false, // Still propagating
            );
        }
    }

    /// Called when a task enters finalizing phase.
    ///
    /// This should be called when TaskState transitions to Finalizing.
    pub fn on_task_finalizing(
        &self,
        task_id: TaskId,
        cancel_reason: &CancelReason,
        cancel_kind: CancelKind,
    ) {
        if let Some(&trace_id) = self.task_traces.read().get(&task_id) {
            self.tracer.record_step(
                trace_id,
                format!("{task_id:?}"),
                EntityType::Task,
                cancel_reason,
                cancel_kind,
                "Finalizing".to_string(),
                None,
                false, // Still finalizing
            );
        }
    }

    /// Called when a task completes cancellation.
    ///
    /// This should be called from TaskRecord::complete() when the task
    /// reaches terminal state with Cancelled outcome.
    pub fn on_task_cancel_completed(&self, task_id: TaskId) {
        // Extract the removal into a `let` binding so the `RwLockWriteGuard`
        // produced by `task_traces.write()` drops at the end of THIS
        // statement. If we inline the `remove(...)` into the `if let`
        // scrutinee below, the write-guard's lifetime is extended to the
        // end of the `if let` block, and the subsequent
        // `self.task_traces.read()` tries to re-acquire the same
        // non-reentrant `parking_lot::RwLock` — hard self-deadlock
        // (observed as `test_task_cancel_flow` hanging indefinitely).
        let removed_trace_id = self.task_traces.write().remove(&task_id);
        if let Some(trace_id) = removed_trace_id {
            // Check if this was the root task of the trace via reference counting
            let should_complete_trace = {
                let mut refs = self.trace_refs.write();
                if let Some(count) = refs.get_mut(&trace_id) {
                    *count -= 1;
                    if *count == 0 {
                        refs.remove(&trace_id);
                        true
                    } else {
                        false
                    }
                } else {
                    true
                }
            };

            if should_complete_trace {
                self.tracer.complete_trace(trace_id);
            }
        }
    }

    /// Called when a region begins cancellation.
    ///
    /// This should be called from RegionRecord::begin_close() when cancellation
    /// is propagated to child regions.
    pub fn on_region_cancel_initiated(
        &self,
        region_id: RegionId,
        cancel_reason: &CancelReason,
        cancel_kind: CancelKind,
        parent_region: Option<RegionId>,
    ) {
        // A repeated request, for example with a stronger reason, stays in the trace of the first.
        let tracked = self.region_traces.read().get(&region_id).copied();

        // Check if this is part of an existing trace
        let (trace_id, _is_new_trace) = if let Some(trace_id) = tracked {
            (trace_id, false)
        } else if let Some(parent) = parent_region {
            if let Some(&parent_trace_id) = self.region_traces.read().get(&parent) {
                (parent_trace_id, false)
            } else {
                let trace_id = self.tracer.start_trace(
                    format!("{region_id:?}"),
                    EntityType::Region,
                    cancel_reason,
                    cancel_kind,
                );
                (trace_id, true)
            }
        } else {
            let trace_id = self.tracer.start_trace(
                format!("{region_id:?}"),
                EntityType::Region,
                cancel_reason,
                cancel_kind,
            );
            (trace_id, true)
        };

        // Record the step
        let parent_entity = parent_region.map(|id| format!("{id:?}"));
        self.tracer.record_step(
            trace_id,
            format!("{region_id:?}"),
            EntityType::Region,
            cancel_reason,
            cancel_kind,
            "Closing".to_string(),
            parent_entity,
            false,
        );

        // Track the trace for this region
        if tracked.is_none() {
            self.region_traces.write().insert(region_id, trace_id);
            *self.trace_refs.write().entry(trace_id).or_insert(0) += 1;
        }
    }

    /// Called when a region state transitions during cancellation.
    pub fn on_region_state_transition(
        &self,
        region_id: RegionId,
        _from_state: RegionState,
        to_state: RegionState,
        cancel_reason: Option<&CancelReason>,
        cancel_kind: Option<CancelKind>,
    ) {
        if let Some(&trace_id) = self.region_traces.read().get(&region_id) {
            // Only record if this is a cancellation-related transition
            if matches!(
                to_state,
                RegionState::Closing | RegionState::Draining | RegionState::Finalizing
            ) {
                if let (Some(reason), Some(kind)) = (cancel_reason, cancel_kind) {
                    self.tracer.record_step(
                        trace_id,
                        format!("{region_id:?}"),
                        EntityType::Region,
                        reason,
                        kind,
                        format!("{to_state:?}"),
                        None,
                        to_state == RegionState::Closed, // Complete when closed
                    );
                }
            }
        }
    }

    /// Called when a region closes completely.
    ///
    /// This should be called when RegionState reaches Closed.
    pub fn on_region_closed(&self, region_id: RegionId) {
        // Same non-reentrant RwLock self-deadlock pattern as
        // `on_task_cancel_completed` above — extract the `remove(...)`
        // into a `let` binding so the write guard drops before the
        // subsequent read acquisitions inside the `if let` body.
        let removed_trace_id = self.region_traces.write().remove(&region_id);
        if let Some(trace_id) = removed_trace_id {
            // Check if this was the root region of the trace via reference counting
            let should_complete_trace = {
                let mut refs = self.trace_refs.write();
                if let Some(count) = refs.get_mut(&trace_id) {
                    *count -= 1;
                    if *count == 0 {
                        refs.remove(&trace_id);
                        true
                    } else {
                        false
                    }
                } else {
                    true
                }
            };

            if should_complete_trace {
                self.tracer.complete_trace(trace_id);
            }
        }
    }

    /// Gets traces currently being tracked for tasks.
    #[must_use]
    pub fn active_task_traces(&self) -> HashMap<TaskId, CancellationTraceId> {
        self.task_traces.read().clone()
    }

    /// Gets traces currently being tracked for regions.
    #[must_use]
    pub fn active_region_traces(&self) -> HashMap<RegionId, CancellationTraceId> {
        self.region_traces.read().clone()
    }

    /// Completes orphaned traces (for periodic maintenance): those that no tracked task or region
    /// belongs to and that saw no step for
    /// [`stuck_cancellation_timeout_ms`](CancellationTracerConfig::stuck_cancellation_timeout_ms).
    ///
    /// A task or region that never reports its end stays tracked, and so does its trace.
    pub fn cleanup_orphaned_traces(&self) {
        let stuck = self.tracer.stuck_traces();
        let mut owned: HashSet<_> = self.task_traces.read().values().copied().collect();
        owned.extend(self.region_traces.read().values().copied());
        for trace_id in stuck {
            if !owned.contains(&trace_id) {
                self.trace_refs.write().remove(&trace_id);
                self.tracer.complete_trace(trace_id);
            }
        }
    }
}

/// Example integration points showing where hooks would be called.
#[cfg(feature = "test-internals")]
pub mod integration_examples {

    /// Example of how TaskRecord::request_cancel_with_budget would be modified.
    ///
    /// ```rust,ignore
    /// impl TaskRecord {
    ///     pub fn request_cancel_with_budget(
    ///         &mut self,
    ///         reason: CancelReason,
    ///         cleanup_budget: Budget,
    ///         tracer: Option<&CancellationTracerIntegration>,
    ///     ) -> bool {
    ///         // ... existing logic ...
    ///
    ///         match &mut self.state {
    ///             TaskState::Created | TaskState::Running => {
    ///                 self.state = TaskState::CancelRequested {
    ///                     reason: reason.clone(),
    ///                     cleanup_budget,
    ///                 };
    ///                 self.phase.store(TaskPhase::CancelRequested);
    ///
    ///                 // NEW: Hook for cancellation tracing
    ///                 if let Some(tracer) = tracer {
    ///                     tracer.on_task_cancel_initiated(
    ///                         self.id,
    ///                         &reason,
    ///                         reason.kind,
    ///                         None, // Would need parent task context
    ///                     );
    ///                 }
    ///
    ///                 true
    ///             }
    ///             // ... other cases ...
    ///         }
    ///     }
    /// }
    /// ```
    pub fn example_task_integration() {
        // This is just documentation - the actual integration would happen
        // in the TaskRecord and RegionRecord implementations.
    }

    /// Example of how RegionRecord::begin_close would be modified.
    ///
    /// ```rust,ignore
    /// impl RegionRecord {
    ///     pub fn begin_close(
    ///         &mut self,
    ///         reason: Option<CancelReason>,
    ///         tracer: Option<&CancellationTracerIntegration>,
    ///     ) {
    ///         // ... existing logic ...
    ///
    ///         if let Some(reason) = &reason {
    ///             // NEW: Hook for cancellation tracing
    ///             if let Some(tracer) = tracer {
    ///                 tracer.on_region_cancel_initiated(
    ///                     self.id,
    ///                     reason,
    ///                     reason.kind,
    ///                     self.parent_id, // Parent region for trace propagation
    ///                 );
    ///             }
    ///         }
    ///
    ///         // ... rest of implementation ...
    ///     }
    /// }
    /// ```
    pub fn example_region_integration() {
        // This is just documentation
    }
}

#[cfg(test)]
#[path = "runtime_integration_inline_tests.rs"]
mod tests;
