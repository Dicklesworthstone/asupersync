//! §3.2.5 cancellation automaton — per-cell property tests
//! (bead asupersync-7ntvjs).
//!
//! `asupersync_v4_formal_semantics.md` §3.2.5 specifies a deterministic
//! automaton over `(phase, reason, budget, mask)` driven by six events:
//!
//!     Event ::= Request(reason) | MaskSection(n) | MaskedPoll | Checkpoint
//!             | CleanupDone | FinalizersDone
//!
//! The full transition table has 24 cells — one per
//! (Running, CancelRequested, Cancelling, Finalizing) × Event combination.
//! Most are no-ops or invalid; the spec lists ten legal transitions plus
//! the implicit "ignore" cells. This file exercises every cell and asserts:
//!
//!   1. Legal cells produce exactly the spec's target phase.
//!   2. `Request` is idempotent and only ever **strengthens** the reason
//!      and **tightens** the budget (monotonicity of the protocol).
//!   3. A masked poll lowers `mask` by one, only `MaskSection` raises it, and a
//!      checkpoint under a mask changes nothing (INV-MASK-BOUNDED). That the
//!      runtime does the same is shown in `src/lab/cancel_mask_observation_tests.rs`.
//!   4. Non-applicable events on a phase are no-ops (the implementation
//!      may panic or error, but the abstract automaton stutters).
//!
//! The model is a self-contained pure executable mirror of §3.2.5; it builds
//! on the runtime's public `CancelReason::strengthen` so any change to
//! reason ordering flows through this test suite.

use asupersync::types::Budget;
use asupersync::types::cancel::{CancelKind, CancelReason};

/// Phase identifier (matches `TaskState` discriminants relevant to the
/// cancellation protocol — Running through Finalizing). `Completed` is the
/// terminal sink and isn't part of the automaton's input vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Running,
    CancelRequested,
    Cancelling,
    Finalizing,
    Completed,
}

#[derive(Debug, Clone)]
struct AutomatonState {
    phase: Phase,
    reason: Option<CancelReason>,
    budget: Budget,
    mask: u32,
}

impl AutomatonState {
    fn fresh(mask: u32) -> Self {
        Self {
            phase: Phase::Running,
            reason: None,
            budget: Budget::INFINITE,
            mask,
        }
    }
}

#[derive(Debug, Clone)]
enum Event {
    Request(CancelReason),
    /// From now on a mask covers this many of the task's coming polls.
    MaskSection(u32),
    /// One poll under a mask is over.
    MaskedPoll,
    Checkpoint,
    CleanupDone,
    FinalizersDone,
}

/// The §3.2.5 automaton, transcribed verbatim. Returns `None` if the cell is
/// "stutter / not applicable" (the abstract automaton silently ignores
/// events that don't have a transition for the current phase).
fn step(state: &AutomatonState, event: &Event) -> Option<AutomatonState> {
    let mut next = state.clone();
    match (state.phase, event) {
        // Running × Request -> CancelRequested
        (Phase::Running, Event::Request(r)) => {
            next.phase = Phase::CancelRequested;
            next.reason = Some(r.clone());
            next.budget = next.budget.meet(Budget::MINIMAL);
            Some(next)
        }
        // Running × MaskSection -> Running with the new mask
        // CancelRequested × MaskSection -> CancelRequested with the new mask
        (Phase::Running | Phase::CancelRequested, Event::MaskSection(polls)) => {
            next.mask = *polls;
            Some(next)
        }
        // CancelRequested × Request -> CancelRequested (strengthen + tighten)
        (Phase::CancelRequested, Event::Request(r)) => {
            apply_request(&mut next, r);
            Some(next)
        }
        // CancelRequested × Checkpoint when mask=0 -> Cancelling
        (Phase::CancelRequested, Event::Checkpoint) if state.mask == 0 => {
            next.phase = Phase::Cancelling;
            Some(next)
        }
        // CancelRequested × MaskedPoll when mask>0 -> CancelRequested with mask--
        (Phase::CancelRequested, Event::MaskedPoll) if state.mask > 0 => {
            next.mask = state.mask - 1;
            Some(next)
        }
        // Cancelling × Request -> Cancelling (strengthen + tighten)
        (Phase::Cancelling, Event::Request(r)) => {
            apply_request(&mut next, r);
            Some(next)
        }
        // Cancelling × CleanupDone -> Finalizing
        (Phase::Cancelling, Event::CleanupDone) => {
            next.phase = Phase::Finalizing;
            Some(next)
        }
        // Finalizing × Request -> Finalizing (strengthen + tighten)
        (Phase::Finalizing, Event::Request(r)) => {
            apply_request(&mut next, r);
            Some(next)
        }
        // Finalizing × FinalizersDone -> Completed(Cancelled(reason))
        (Phase::Finalizing, Event::FinalizersDone) => {
            next.phase = Phase::Completed;
            Some(next)
        }
        // All other (phase, event) cells are not in the spec's transition
        // table: the automaton stutters.
        _ => None,
    }
}

fn apply_request(state: &mut AutomatonState, incoming: &CancelReason) {
    match &mut state.reason {
        Some(existing) => {
            existing.strengthen(incoming);
        }
        None => {
            state.reason = Some(incoming.clone());
        }
    }
    state.budget = state.budget.meet(Budget::MINIMAL);
}

// --- Test helpers ---------------------------------------------------------

fn r_user() -> CancelReason {
    CancelReason::user("user-cancel")
}
fn r_timeout() -> CancelReason {
    CancelReason::timeout()
}
fn r_failfast() -> CancelReason {
    CancelReason::sibling_failed()
}
fn r_parent() -> CancelReason {
    CancelReason::new(CancelKind::ParentCancelled)
}
fn r_shutdown() -> CancelReason {
    CancelReason::new(CancelKind::Shutdown)
}

// === Cells 1–10: legal transitions ========================================

#[test]
fn cell_running_request_advances_to_cancel_requested() {
    let s = AutomatonState::fresh(0);
    let next = step(&s, &Event::Request(r_user())).expect("legal cell");
    assert_eq!(next.phase, Phase::CancelRequested);
    assert_eq!(next.reason.as_ref().map(|r| r.kind), Some(CancelKind::User));
}

#[test]
fn cell_cancel_requested_request_strengthens_only() {
    let mut s = AutomatonState::fresh(0);
    s = step(&s, &Event::Request(r_user())).unwrap();

    // Apply a strictly more-severe request: reason kind must rise; phase stays.
    let after = step(&s, &Event::Request(r_shutdown())).expect("legal cell");
    assert_eq!(after.phase, Phase::CancelRequested);
    assert_eq!(after.reason.as_ref().unwrap().kind, CancelKind::Shutdown);

    // Apply an equally-severe request: kind must not change.
    let after2 = step(&after, &Event::Request(r_shutdown())).unwrap();
    assert_eq!(after2.reason.as_ref().unwrap().kind, CancelKind::Shutdown);

    // Apply a strictly weaker request: kind must NOT regress.
    let after3 = step(&after2, &Event::Request(r_user())).unwrap();
    assert_eq!(after3.reason.as_ref().unwrap().kind, CancelKind::Shutdown);
}

#[test]
fn cell_cancel_requested_checkpoint_mask_zero_advances_to_cancelling() {
    let mut s = AutomatonState::fresh(0);
    s = step(&s, &Event::Request(r_user())).unwrap();
    assert_eq!(s.mask, 0);
    let next = step(&s, &Event::Checkpoint).expect("legal cell");
    assert_eq!(next.phase, Phase::Cancelling);
    assert_eq!(next.mask, 0);
}

#[test]
fn cell_cancel_requested_masked_poll_decrements_only() {
    let mut s = AutomatonState::fresh(3);
    s = step(&s, &Event::Request(r_user())).unwrap();
    assert_eq!(s.mask, 3);

    let mut current = s;
    for expected in [2u32, 1, 0] {
        // Every checkpoint of a masked poll returns Ok and changes nothing.
        for _ in 0..10 {
            assert!(step(&current, &Event::Checkpoint).is_none());
        }
        let n = step(&current, &Event::MaskedPoll).expect("legal cell");
        assert_eq!(
            n.phase,
            Phase::CancelRequested,
            "no masked poll acknowledges"
        );
        assert_eq!(n.mask, expected, "a masked poll uses up one");
        current = n;
    }
    assert!(
        step(&current, &Event::MaskedPoll).is_none(),
        "no mask, no masked poll"
    );

    // The first Checkpoint outside the mask advances to Cancelling.
    let advance = step(&current, &Event::Checkpoint).expect("legal cell");
    assert_eq!(advance.phase, Phase::Cancelling);
    assert_eq!(advance.mask, 0);
}

#[test]
fn cells_running_and_cancel_requested_mask_section_covers_the_next_polls() {
    let running = step(&AutomatonState::fresh(0), &Event::MaskSection(4)).expect("legal cell");
    assert_eq!(running.phase, Phase::Running);
    assert_eq!(running.mask, 4);

    // A request does not touch the mask, and a second section can follow it.
    let requested = step(&running, &Event::Request(r_user())).unwrap();
    assert_eq!(requested.mask, 4);
    let again = step(&requested, &Event::MaskSection(7)).expect("legal cell");
    assert_eq!(again.phase, Phase::CancelRequested);
    assert_eq!(again.mask, 7);
}

#[test]
fn cell_cancelling_request_strengthens_only() {
    let mut s = AutomatonState::fresh(0);
    s = step(&s, &Event::Request(r_user())).unwrap();
    s = step(&s, &Event::Checkpoint).unwrap();
    assert_eq!(s.phase, Phase::Cancelling);

    let after = step(&s, &Event::Request(r_failfast())).expect("legal cell");
    assert_eq!(after.phase, Phase::Cancelling, "phase preserved");
    assert_eq!(
        after.reason.as_ref().unwrap().kind,
        CancelKind::FailFast,
        "fail-fast strictly stronger than user"
    );

    // Idempotent: same kind again leaves state unchanged on kind axis.
    let again = step(&after, &Event::Request(r_failfast())).unwrap();
    assert_eq!(again.reason.as_ref().unwrap().kind, CancelKind::FailFast);
}

#[test]
fn cell_cancelling_cleanup_done_advances_to_finalizing() {
    let mut s = AutomatonState::fresh(0);
    s = step(&s, &Event::Request(r_user())).unwrap();
    s = step(&s, &Event::Checkpoint).unwrap();
    let next = step(&s, &Event::CleanupDone).expect("legal cell");
    assert_eq!(next.phase, Phase::Finalizing);
}

#[test]
fn cell_finalizing_request_strengthens_only() {
    let mut s = AutomatonState::fresh(0);
    s = step(&s, &Event::Request(r_user())).unwrap();
    s = step(&s, &Event::Checkpoint).unwrap();
    s = step(&s, &Event::CleanupDone).unwrap();
    assert_eq!(s.phase, Phase::Finalizing);

    let after = step(&s, &Event::Request(r_parent())).expect("legal cell");
    assert_eq!(after.phase, Phase::Finalizing, "phase preserved");
    assert_eq!(
        after.reason.as_ref().unwrap().kind,
        CancelKind::ParentCancelled,
        "ParentCancelled stronger than User"
    );
}

#[test]
fn cell_finalizing_finalizers_done_completes() {
    let mut s = AutomatonState::fresh(0);
    s = step(&s, &Event::Request(r_timeout())).unwrap();
    s = step(&s, &Event::Checkpoint).unwrap();
    s = step(&s, &Event::CleanupDone).unwrap();
    let done = step(&s, &Event::FinalizersDone).expect("legal cell");
    assert_eq!(done.phase, Phase::Completed);
    assert_eq!(
        done.reason.as_ref().unwrap().kind,
        CancelKind::Timeout,
        "terminal reason preserved across the protocol"
    );
}

// === Stutter cells: events not applicable to a phase ======================

#[test]
fn stutter_running_checkpoint_is_noop() {
    let s = AutomatonState::fresh(0);
    assert!(
        step(&s, &Event::Checkpoint).is_none(),
        "Checkpoint on Running has no transition"
    );
}

#[test]
fn stutter_mask_events_after_the_acknowledgment_are_noops() {
    let mut s = AutomatonState::fresh(0);
    s = step(&s, &Event::Request(r_user())).unwrap();
    s = step(&s, &Event::Checkpoint).unwrap();
    let finalizing = step(&s, &Event::CleanupDone).unwrap();
    for state in [s, finalizing] {
        assert!(step(&state, &Event::MaskSection(3)).is_none());
        assert!(step(&state, &Event::MaskedPoll).is_none());
    }
}

#[test]
fn stutter_running_cleanup_and_finalizers_done_are_noops() {
    let s = AutomatonState::fresh(0);
    assert!(step(&s, &Event::CleanupDone).is_none());
    assert!(step(&s, &Event::FinalizersDone).is_none());
}

#[test]
fn stutter_cancel_requested_cleanup_and_finalizers_done_are_noops() {
    let mut s = AutomatonState::fresh(0);
    s = step(&s, &Event::Request(r_user())).unwrap();
    assert!(step(&s, &Event::CleanupDone).is_none());
    assert!(step(&s, &Event::FinalizersDone).is_none());
}

#[test]
fn stutter_cancelling_finalizers_done_is_noop() {
    let mut s = AutomatonState::fresh(0);
    s = step(&s, &Event::Request(r_user())).unwrap();
    s = step(&s, &Event::Checkpoint).unwrap();
    assert!(step(&s, &Event::FinalizersDone).is_none());
    assert!(step(&s, &Event::Checkpoint).is_none());
}

#[test]
fn stutter_finalizing_checkpoint_and_cleanup_are_noops() {
    let mut s = AutomatonState::fresh(0);
    s = step(&s, &Event::Request(r_user())).unwrap();
    s = step(&s, &Event::Checkpoint).unwrap();
    s = step(&s, &Event::CleanupDone).unwrap();
    assert!(step(&s, &Event::Checkpoint).is_none());
    assert!(step(&s, &Event::CleanupDone).is_none());
}

// === Cross-cell properties ================================================

#[test]
fn property_request_idempotent_per_phase() {
    // Apply the same Request event twice; the second application must not
    // change the kind axis.
    let phases_under_test: Vec<fn() -> AutomatonState> = vec![
        || {
            // Running -> CancelRequested
            let s = AutomatonState::fresh(0);
            step(&s, &Event::Request(r_user())).unwrap()
        },
        || {
            // Cancelling
            let mut s = AutomatonState::fresh(0);
            s = step(&s, &Event::Request(r_user())).unwrap();
            step(&s, &Event::Checkpoint).unwrap()
        },
        || {
            // Finalizing
            let mut s = AutomatonState::fresh(0);
            s = step(&s, &Event::Request(r_user())).unwrap();
            s = step(&s, &Event::Checkpoint).unwrap();
            step(&s, &Event::CleanupDone).unwrap()
        },
    ];

    for build in phases_under_test {
        let s0 = build();
        let s1 = step(&s0, &Event::Request(r_failfast())).unwrap();
        let s2 = step(&s1, &Event::Request(r_failfast())).unwrap();
        assert_eq!(
            s1.reason.as_ref().unwrap().kind,
            s2.reason.as_ref().unwrap().kind,
            "idempotent Request must not change kind on replay (phase={:?})",
            s0.phase
        );
        assert_eq!(s1.phase, s2.phase, "phase preserved on idempotent replay");
    }
}

#[test]
fn property_reason_severity_is_monotone() {
    // Across an arbitrary sequence of legal events, the cancel reason kind
    // must be monotone non-decreasing once it has been set.
    let events = vec![
        Event::Request(r_user()),     // -> CancelRequested(User)
        Event::Request(r_failfast()), // -> CancelRequested(FailFast)
        Event::Request(r_user()),     // weaker; must not regress
        Event::Checkpoint,            // -> Cancelling
        Event::Request(r_parent()),   // -> Cancelling(ParentCancelled)
        Event::Request(r_failfast()), // weaker; must not regress
        Event::CleanupDone,           // -> Finalizing
        Event::Request(r_shutdown()), // -> Finalizing(Shutdown)
        Event::Request(r_timeout()),  // weaker; must not regress
        Event::FinalizersDone,        // -> Completed
    ];

    let mut s = AutomatonState::fresh(0);
    let mut last_kind_ord: u8 = 0;
    for ev in &events {
        if let Some(next) = step(&s, ev) {
            if let Some(reason) = &next.reason {
                let ord = reason.kind as u8;
                assert!(
                    ord >= last_kind_ord,
                    "reason kind regressed: was {last_kind_ord}, now {ord}"
                );
                last_kind_ord = ord;
            }
            s = next;
        }
    }
    assert_eq!(s.phase, Phase::Completed);
    assert_eq!(s.reason.as_ref().unwrap().kind, CancelKind::Shutdown);
}

#[test]
fn property_terminal_phase_is_absorbing() {
    // Once Completed, no event re-opens the automaton.
    let mut s = AutomatonState::fresh(0);
    s = step(&s, &Event::Request(r_user())).unwrap();
    s = step(&s, &Event::Checkpoint).unwrap();
    s = step(&s, &Event::CleanupDone).unwrap();
    s = step(&s, &Event::FinalizersDone).unwrap();
    assert_eq!(s.phase, Phase::Completed);

    for ev in [
        Event::Request(r_shutdown()),
        Event::MaskSection(1),
        Event::MaskedPoll,
        Event::Checkpoint,
        Event::CleanupDone,
        Event::FinalizersDone,
    ] {
        assert!(step(&s, &ev).is_none(), "Completed must absorb all events");
    }
}

#[test]
fn property_only_masked_polls_use_up_a_mask() {
    // Across any reachable trace: MaskSection sets the mask, MaskedPoll takes one,
    // and every other event leaves it alone.
    let mut s = AutomatonState::fresh(0);
    let trace = vec![
        Event::MaskSection(3),
        Event::Request(r_user()),
        Event::Checkpoint, // masked: Ok
        Event::MaskedPoll,
        Event::Request(r_failfast()),
        Event::Checkpoint, // masked: Ok
        Event::MaskedPoll,
        Event::MaskSection(2), // a second section after the request
        Event::MaskedPoll,
        Event::MaskedPoll,
        Event::Checkpoint, // outside a mask: Cancelling
        Event::CleanupDone,
        Event::FinalizersDone,
    ];
    let mut acknowledged_with = None;
    for ev in trace {
        let mask = s.mask;
        let Some(next) = step(&s, &ev) else {
            assert!(matches!(ev, Event::Checkpoint) && mask > 0, "{ev:?}");
            continue;
        };
        let expected = match ev {
            Event::MaskSection(polls) => polls,
            Event::MaskedPoll => mask - 1,
            _ => mask,
        };
        assert_eq!(next.mask, expected, "after {ev:?}");
        if next.phase == Phase::Cancelling && s.phase == Phase::CancelRequested {
            acknowledged_with = Some(mask);
        }
        s = next;
    }
    assert_eq!(acknowledged_with, Some(0), "no acknowledgment under a mask");
    assert_eq!(s.phase, Phase::Completed);
}

#[test]
fn property_full_state_table_size_matches_spec() {
    // §3.2.5 lists 4 input phases × 6 events = 24 (phase, event) cells.
    // Of those, 10 (phase, event) pairs are legal transitions and 14 are
    // stutter no-ops. Two of the ten depend on the mask: a Checkpoint
    // acknowledges only at mask=0, and a MaskedPoll exists only at mask>0.
    // So a cell counts as legal when it is legal with or without a mask.
    let phase_builders: Vec<fn() -> AutomatonState> = vec![
        || AutomatonState::fresh(0),
        || {
            let s = AutomatonState::fresh(0);
            step(&s, &Event::Request(r_user())).unwrap()
        },
        || {
            let mut s = AutomatonState::fresh(0);
            s = step(&s, &Event::Request(r_user())).unwrap();
            step(&s, &Event::Checkpoint).unwrap()
        },
        || {
            let mut s = AutomatonState::fresh(0);
            s = step(&s, &Event::Request(r_user())).unwrap();
            s = step(&s, &Event::Checkpoint).unwrap();
            step(&s, &Event::CleanupDone).unwrap()
        },
    ];
    let events_under_test = vec![
        Event::Request(r_user()),
        Event::MaskSection(2),
        Event::MaskedPoll,
        Event::Checkpoint,
        Event::CleanupDone,
        Event::FinalizersDone,
    ];

    let mut legal = 0;
    let mut stutter = 0;
    for build in &phase_builders {
        for ev in &events_under_test {
            let unmasked = build();
            let mut masked = build();
            masked.mask = 2;
            if step(&unmasked, ev).is_some() || step(&masked, ev).is_some() {
                legal += 1;
            } else {
                stutter += 1;
            }
        }
    }
    assert_eq!(legal, 10, "10 legal (phase, event) cells per spec §3.2.5");
    assert_eq!(stutter, 14, "14 stutter cells per spec §3.2.5");
    assert_eq!(legal + stutter, 24);
}
