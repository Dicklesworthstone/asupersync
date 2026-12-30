# TLA+ Bounded Model-Check Scenario Configuration (SEM-07.4)

**Bead**: `asupersync-3cddg.7.4`
**Parent**: SEM-07 Projection Track: TLA Model and Invariant Alignment
**Date**: 2026-03-02
**Author**: SapphireHill

---

## 1. Purpose

This document defines the TLC model-check scenario set, parameter bounds, expected invariant outcomes, and reproduction instructions. It ensures model checking is reproducible without hidden environment assumptions.

---

## 2. Model Overview

**Spec file**: `formal/tla/Asupersync.tla`
**Config files**: `formal/tla/Asupersync_MC.cfg` (safety), `formal/tla/Asupersync_Live.cfg` (liveness)
**Runner scripts**: `scripts/run_model_check.sh` (safety and liveness), `scripts/run_tla_scenarios.sh` (safety, with a choice of constants)

The state counts below were measured on 2026-12-28 with TLC v1.8.0. A complete
search of the same model gives the same count on every machine. The times come
from two workers on a heavily loaded Mac, so they are only a rough guide.

The TLA+ model covers three interacting state machines:
1. **Task lifecycle**: Spawned → Running → [CancelRequested → CancelMasked → CancelAcknowledged → Finalizing →] Completed
2. **Region lifecycle**: Open → Closing → ChildrenDone → Finalizing → Quiescent → Closed
3. **Obligation lifecycle**: Reserved → Committed | Aborted | Leaked

---

## 3. Scenario Configurations

### 3.1 Scenario S1: Minimal (Default CI)

**Purpose**: Smallest configuration exercising all state machines.

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| TaskIds | {1, 2} | Two tasks enable cancel interleaving |
| RegionIds | {1, 2} | Two regions enable parent/child nesting |
| ObligationIds | {1} | One obligation exercises full lifecycle |
| RootRegion | 1 | Designates region 1 as root |
| MAX_MASK | 2 | A masked section can cover two polls, so a cancel can arrive before, between and after them |

**Expected outcome**:
- Status: PASS (0 violations)
- State space: 58,750 distinct states, 387,417 generated
- Liveness (`Asupersync_Live.cfg`, one task): PASS, 54 distinct states

**Reproduction command**:
```bash
TLA_TOOLS_JAR=/path/to/tla2tools.jar scripts/run_model_check.sh --ci
```

**Output artifacts**:
- `formal/tla/output/result.json` — structured result
- `formal/tla/output/tlc_*.log`, `tlc_*_live.log` — full TLC output logs

### 3.2 Scenario S2: Extended Task Set

**Purpose**: Increased task count for richer cancel interleavings.

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| TaskIds | {1, 2, 3} | Three tasks exercise concurrent cancel races |
| RegionIds | {1, 2} | Same two-region nesting |
| ObligationIds | {1} | Same single obligation |
| RootRegion | 1 | Same root |
| MAX_MASK | 2 | Same mask bound |

**Expected outcome**:
- Status: PASS (0 violations)
- State space: 2,053,464 distinct states, 19,515,601 generated
- Runtime: about 5 minutes

**Reproduction**: §7.3, with the constants of this table.

### 3.3 Scenario S3: Extended Region Set

**Purpose**: Three-level region nesting for deeper structured concurrency coverage.

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| TaskIds | {1, 2} | Same two tasks |
| RegionIds | {1, 2, 3} | Three regions enable root→child→grandchild |
| ObligationIds | {1} | Same single obligation |
| RootRegion | 1 | Same root |
| MAX_MASK | 2 | Same mask bound |

**Expected outcome**:
- Status: PASS (0 violations)
- State space: 1,322,522 distinct states, 9,613,166 generated
- Runtime: about 3 minutes

**Reproduction**: §7.3, with the constants of this table.

### 3.4 Scenario S4: Extended Obligations

**Purpose**: Multiple obligations to exercise concurrent obligation resolution.

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| TaskIds | {1, 2} | Same two tasks |
| RegionIds | {1, 2} | Same two regions |
| ObligationIds | {1, 2} | Two obligations exercise concurrent lifecycle |
| RootRegion | 1 | Same root |
| MAX_MASK | 2 | Same mask bound |

**Expected outcome**:
- Status: PASS (0 violations)
- State space: 424,626 distinct states, 3,044,773 generated
- Runtime: about 1 minute

**Reproduction**: §7.3, with the constants of this table.

### 3.5 Scenario S5: Longer Masks

**Purpose**: Masked sections of up to three polls.

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| TaskIds | {1, 2} | Same two tasks |
| RegionIds | {1, 2} | Same two regions |
| ObligationIds | {1} | Same single obligation |
| RootRegion | 1 | Same root |
| MAX_MASK | 3 | The largest value that `AssumptionEnvelopeInvariant` admits |

**Expected outcome**:
- Status: PASS (0 violations)
- State space: 92,778 distinct states, 726,491 generated
- Runtime: less than 1 minute

**Reproduction**: §7.3, with the constants of this table.

### 3.6 Scenario S6: Full (Stress)

**Purpose**: Maximum tractable configuration for thorough state-space coverage.

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| TaskIds | {1, 2, 3} | Three tasks |
| RegionIds | {1, 2, 3} | Three regions |
| ObligationIds | {1, 2} | Two obligations |
| RootRegion | 1 | Same root |
| MAX_MASK | 3 | Longer masks |

**Expected outcome**:
- Status: PASS (0 violations). This is an expectation: no complete run of S6 is recorded.
- State space and runtime: not measured. S2 and S3 each enlarge one set and have
  1.3 and 2.1 million states, so expect far more than that and hours of runtime.

**Reproduction**: `scripts/run_tla_scenarios.sh --scenario full` is close to it
(MAX_MASK = 2). For MAX_MASK = 3 see §7.3.

---

## 4. Checked Invariants

All scenarios check the same invariant set:

| Invariant | Canonical Rule | Type |
|-----------|---------------|------|
| TypeInvariant | (structural) | Safety |
| WellFormedInvariant | (structural) | Safety |
| NoOrphanTasks | #34 (inv.ownership.no_orphan_task) | Safety |
| NoLeakedObligations | #17, #20 (rule.obligation.leak_on_close, rule.obligation.close_gate) | Safety |
| CloseImpliesQuiescent | #27 (rule.region.close_implies_quiescent) | Safety |
| MaskBoundedInvariant | #11 (rule.cancel.mask_bounded) | Safety |
| MaskMonotoneInvariant | #12 (rule.cancel.mask_monotone) | Safety |
| CancelIdempotenceStructural | #5 (rule.cancel.idempotent) | Safety |
| ReplyLinearityInvariant | SINV-1 (spork) | Safety |
| RegistryLeaseInvariant | SINV-3 (spork) | Safety |
| AssumptionEnvelopeInvariant | (model assumption check) | Meta |
| MaskedTaskStaysRequested | #10 (rule.cancel.checkpoint_masked) | Action property: no step under a mask acknowledges |

### 4.1 Temporal Property (Liveness)

| Property | Canonical Rule | Type |
|----------|---------------|------|
| CancelTerminates | #4 (rule.cancel.eventually_ack) | Liveness |

`scripts/run_model_check.sh` checks it after the safety configuration, with
`formal/tla/Asupersync_Live.cfg` (`SPECIFICATION LiveSpec`, one task, one region,
no obligation, MAX_MASK = 2).

`LiveSpec` is an assumption about the scheduler: a cancelled task gets its steps
(strong fairness for the acknowledgement, weak fairness for the two steps after
it). `CancelTerminates` has one premise about the program,
`ProgramLeavesItsMasks`: the task gets to a poll that no mask covers, again and
again. Without this premise the property is false. A program that opens one masked
section after the other never acknowledges.

---

## 5. Assumption Envelope

The model operates under bounded assumptions (not safety guarantees):

| Assumption | Bounded By | Impact |
|------------|-----------|--------|
| Finite task set | TaskIds constant | No dynamic task creation |
| Finite region set | RegionIds constant | No dynamic region nesting |
| Finite obligation set | ObligationIds constant | No dynamic obligation spawning |
| Mask depth bounded | MAX_MASK constant | A masked section covers at most 3 polls. In the runtime its caller chooses the number |
| Single cancel reason | ADR-003 | No cancel kind distinction |
| No wall-clock time | Abstracted | No deadline/timeout modeling |
| No obligation kinds | Abstracted | Only state transitions matter |
| Outcome severity abstracted | ADR-008 | No severity tags |
| Combinator rules not modeled | ADR-005 | Runtime oracle coverage |
| Determinism not modeled | ADR-007 | LabRuntime coverage |

The `AssumptionEnvelopeInvariant` validates that model execution stays within these bounds.

---

## 6. Abstraction Decisions (ADR Cross-Reference)

| ADR | Decision | Scope Impact |
|-----|----------|-------------|
| ADR-003 | Cancel propagation projected to direct children only | TLA models direct-child cancel; Lean is primary assurance |
| ADR-004 | Finalizer body abstracted | State transitions modeled; body content abstracted |
| ADR-005 | Combinator rules not modeled | Runtime law tests provide coverage |
| ADR-007 | Determinism scoped to LabRuntime | Not a TLA concern |
| ADR-008 | Outcome severity abstracted | No severity tags in TLA model |

---

## 7. Reproduction Guide

### 7.1 Prerequisites

- TLC model checker (Java-based): `tla2tools.jar` from the [TLA+ releases](https://github.com/tlaplus/tlaplus/releases).
  `run_model_check.sh` finds it through `TLA_TOOLS_JAR`, `run_tla_scenarios.sh` through `TLC_JAR`.
  Without TLC both scripts report `skipped` and exit 0. That is not a result.
- `scripts/run_model_check.sh` in PATH or run from project root

### 7.2 Running Scenarios

```bash
# S1, safety and liveness
scripts/run_model_check.sh --ci

# Validate result
cat formal/tla/output/result.json

# Run scenario validation tests (no TLC required)
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_semantic_tla_docs cargo test --test semantic_tla_scenarios -- --nocapture

# Safety with other constants:
#   minimal   1 task, 1 region, 0 obligations, MAX_MASK 1 (42 distinct states)
#   standard  the constants of S1 (default)
#   full      3 tasks, 3 regions, 2 obligations, MAX_MASK 2 (not measured)
scripts/run_tla_scenarios.sh --json --scenario minimal
```

### 7.3 Running S2 to S6

No script has these constants. Copy the configuration, change its `CONSTANTS`
block and run TLC on it from the project root:

```bash
cp formal/tla/Asupersync_MC.cfg "${TMPDIR:-/tmp}/S2.cfg"
# edit TaskIds, RegionIds, ObligationIds and MAX_MASK in the copy
java -XX:+UseParallelGC -cp /path/to/tla2tools.jar tlc2.TLC -workers auto -deadlock \
  -metadir "${TMPDIR:-/tmp}/tlc-states" -config "${TMPDIR:-/tmp}/S2.cfg" formal/tla/Asupersync.tla
```

`-deadlock` tells TLC that a state without a next step is no error: a run in which
everything is closed ends there. `-metadir` keeps TLC's files out of the project.

### 7.4 Output Validation

After any TLC run, verify:
1. `formal/tla/output/result.json` has `"status": "pass"` and `"violations": 0`.
2. The number of distinct states is the one of the scenario above. A changed
   model has another number: measure it and update the scenario.
3. All listed invariants are in `invariants_checked` array.
4. Log file exists at `formal/tla/output/tlc_*.log`.

### 7.5 Failure Diagnosis

If a scenario fails:
1. Check the TLC log for the counterexample trace.
2. Identify which invariant was violated.
3. Map the invariant to its canonical rule ID (see §4 table).
4. Use `docs/semantic_failure_replay_cookbook.md` §2.4 for TLA+ failure recipes.
5. Run targeted rerun: `scripts/semantic_rerun.sh tla --verbose`.

---

## 8. Scenario Coverage Matrix

| Rule ID | Rule Name | Scenario Coverage |
|:-------:|-----------|:-----------------:|
| #5 | cancel_idempotent | S1-S6 (CancelIdempotenceStructural) |
| #11 | cancel_mask_bounded | S1-S6 (MaskBoundedInvariant) |
| #12 | cancel_mask_monotone | S1-S6 (MaskMonotoneInvariant) |
| #17 | obligation_leak_on_close | S1-S6 (NoLeakedObligations) |
| #20 | obligation_close_gate | S1-S6 (NoLeakedObligations) |
| #27 | region_close_implies_quiescent | S1-S6 (CloseImpliesQuiescent) |
| #34 | ownership_no_orphan_task | S1-S6 (NoOrphanTasks) |

Additional structural coverage:
- Task lifecycle transitions: All scenarios
- Region lifecycle transitions: All scenarios (S3 adds 3-level nesting)
- Obligation lifecycle transitions: S4 adds concurrent obligation coverage
- Masked polls: S5 adds sections of three polls
- Cancel interleaving: S2 adds 3-task race coverage
