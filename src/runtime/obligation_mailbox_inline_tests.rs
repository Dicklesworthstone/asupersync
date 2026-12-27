use super::*;
use crate::cx::Cx;
use crate::lab::{LabConfig, LabRuntime};
use crate::runtime::config::{LeakEscalation, ObligationLeakResponse};
use crate::trace::TraceEventKind;
use crate::types::Budget;
use std::sync::atomic::AtomicUsize;

fn lab() -> LabRuntime {
    let mut runtime = LabRuntime::new(LabConfig::new(0xD1_0001).max_steps(4_096));
    runtime
        .state
        .set_obligation_leak_response(ObligationLeakResponse::Silent);
    runtime
}

fn mailbox_of(runtime: &LabRuntime) -> Arc<ObligationMailbox> {
    Arc::clone(
        runtime
            .state
            .obligation_gateway()
            .expect("lab runtime installs an obligation gateway")
            .mailbox(),
    )
}

#[test]
fn conservation_detects_absent_and_recycled_ticket_bindings() {
    use crate::runtime::obligation_conservation::ObligationConservationIssue;
    use crate::util::ArenaIndex;

    for recycled in [false, true] {
        let (mut runtime, _, holder, cx) = checked_holder(4);
        let mailbox = mailbox_of(&runtime);
        let token = cx
            .try_register_obligation_checked(ObligationKind::SendPermit, holder)
            .unwrap()
            .unwrap();
        let ticket = token.ticket;
        runtime.state.drain_obligation_posts(1);
        let id = mailbox.ticket_binding(ticket).unwrap();
        let observed = recycled.then(|| {
            let index = id.arena_index();
            ObligationId::from_arena(ArenaIndex::new(index.index(), index.generation() + 1))
        });
        {
            let mut tickets = mailbox.tickets.lock().unwrap();
            if let Some(recycled_id) = observed {
                tickets.insert(ticket, recycled_id);
            } else {
                tickets.remove(&ticket);
            }
        }
        let fault = runtime
            .state
            .check_obligation_conservation()
            .violation
            .unwrap();
        assert_eq!(fault.obligation, Some(id));
        assert_eq!(fault.ticket, Some(ticket));
        assert_eq!(
            fault.issue,
            ObligationConservationIssue::TicketBindingMismatch { observed }
        );
        mailbox.tickets.lock().unwrap().insert(ticket, id);
        assert!(token.abort(ObligationAbortReason::Explicit));
        runtime.state.drain_obligation_posts(64);
    }
}

/// A post whose application unwinds (a leak under the Panic policy)
/// leaves the posts behind it queued for the next drain. A batch drain
/// dropped them: the next token's Reserve was lost, its Commit refused,
/// and its region could never close.
#[test]
fn a_panicking_post_leaves_the_rest_of_the_batch_queued() {
    let (mut runtime, _region, holder, cx) = checked_holder(4);
    runtime
        .state
        .set_obligation_leak_response(ObligationLeakResponse::Panic);
    let mailbox = mailbox_of(&runtime);
    let leaked = cx
        .try_register_obligation_checked(ObligationKind::SendPermit, holder)
        .unwrap()
        .unwrap();
    drop(leaked);
    let kept = cx
        .try_register_obligation_checked(ObligationKind::SendPermit, holder)
        .unwrap()
        .unwrap();
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime.state.drain_obligation_posts(64)
    }));
    assert!(
        panicked.is_err(),
        "the leak post panics under the Panic policy"
    );
    assert!(kept.commit());
    runtime.state.drain_obligation_posts(64);
    let stats = mailbox.stats();
    assert_eq!(stats.refused, 0, "the Reserve behind the panic survived");
    assert_eq!(stats.committed, 1);
    assert_eq!(stats.posted, stats.applied);
}

fn checked_holder(limit: usize) -> (LabRuntime, RegionId, TaskId, Cx) {
    let mut runtime = lab();
    let region = runtime.state.create_root_region(Budget::INFINITE);
    let (holder, _handle) = runtime
        .state
        .create_task(region, Budget::INFINITE, std::future::pending::<()>())
        .expect("live holder");
    let record = runtime.state.region(region).unwrap();
    let mut limits = record.limits();
    limits.max_obligations = Some(limit);
    record.set_limits(limits);
    let cx = runtime.state.task(holder).unwrap().cx.clone().unwrap();
    (runtime, region, holder, cx)
}

fn transfer_holder(runtime: &mut LabRuntime, region: RegionId) -> (TaskId, Cx) {
    let (holder, _handle) = runtime
        .state
        .create_task(region, Budget::INFINITE, std::future::pending::<()>())
        .unwrap();
    let cx = runtime.state.task(holder).unwrap().cx.clone().unwrap();
    (holder, cx)
}

fn checked_child_holder(limit: usize) -> (LabRuntime, RegionId, RegionId, TaskId, Cx) {
    let mut runtime = lab();
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let region = runtime
        .state
        .create_child_region(root, Budget::INFINITE)
        .expect("source child under the sole runtime root");
    let (holder, cx) = transfer_holder(&mut runtime, region);
    let record = runtime.state.region(region).unwrap();
    let mut limits = record.limits();
    limits.max_obligations = Some(limit);
    record.set_limits(limits);
    // Exactly two regions: closing the source child cannot cancel its
    // parent, which is the destination/spare accounting region.
    (runtime, root, region, holder, cx)
}

fn complete_transfer_holder(runtime: &mut LabRuntime, holder: TaskId) {
    assert!(
        runtime
            .state
            .complete_task(holder, crate::types::Outcome::Ok(()))
    );
    let _effects = runtime.state.task_completed(holder);
    assert!(runtime.state.task(holder).is_none());
}

fn handoff_messages(runtime: &LabRuntime) -> Vec<String> {
    runtime
        .state
        .trace_handle()
        .snapshot()
        .into_iter()
        .filter_map(|event| match event.data {
            crate::trace::TraceData::Message(message)
                if message.starts_with("obligation_handoff_v1 ") =>
            {
                Some(message)
            }
            _ => None,
        })
        .collect()
}

#[derive(Debug, Clone, Copy)]
enum FiniteAction {
    Reserve(usize),
    ApplyOne,
    Settle(usize, ObligationResolution),
    Handoff,
    Complete(usize),
    Close,
}

#[derive(Debug)]
struct FiniteOwned {
    root: Arc<AdmittedObligation>,
    original_holder: TaskId,
    original_id: Option<ObligationId>,
    holder: TaskId,
    region: RegionId,
    terminal: Option<ObligationResolution>,
}

#[derive(Debug, Default)]
struct FiniteCoverage {
    checks: usize,
    admitted: usize,
    denied: usize,
    handed_off: usize,
    refused_handoffs: usize,
    completed_live: usize,
    completed_transferred_source: usize,
    applied: usize,
    close_with_unapplied: usize,
}

// The same checker serves every real-state prefix and both planted faults.
// L counts a lineage's pending leaf exactly once; U counts each accepted
// credit whose projection has not retired. Arena rows are never added to L.
fn check_finite_conservation(
    runtime: &LabRuntime,
    mailbox: &ObligationMailbox,
    regions: [RegionId; 2],
    owned: &mut [Option<FiniteOwned>; 2],
    physical: [bool; 2],
) -> Result<(), String> {
    let mut live = [0_usize; 2];
    let mut unapplied = [0_usize; 2];
    let mut expected_live = [0_usize; 2];
    let mut pending_terminal = false;
    let mut original_ids = std::collections::BTreeSet::new();
    let events = runtime.state.trace_handle().snapshot();
    for (index, slot) in owned.iter_mut().enumerate() {
        let Some(slot) = slot else {
            if physical[index] {
                return Err(format!(
                    "missing_admission: physical slot {index} has no checked credit"
                ));
            }
            continue;
        };
        if slot.terminal.is_none() {
            let region = regions
                .iter()
                .position(|region| *region == slot.region)
                .unwrap();
            expected_live[region] += 1;
        }
        let reservations: Vec<_> = events
            .iter()
            .filter_map(|event| {
                if event.kind == TraceEventKind::ObligationReserve {
                    if let crate::trace::TraceData::Obligation {
                        obligation, task, ..
                    } = event.data
                    {
                        if task == slot.original_holder {
                            return Some(obligation);
                        }
                    }
                }
                None
            })
            .collect();
        if reservations.len() > 1 {
            return Err(format!(
                "duplicate_original_id: slot {index} {reservations:?}"
            ));
        }
        if let Some(id) = reservations.first().copied() {
            if slot.original_id.is_some_and(|original| original != id) {
                return Err(format!("changed_original_id: slot {index}"));
            }
            slot.original_id = Some(id);
            if !original_ids.insert(id) {
                return Err("aliased_original_id".to_owned());
            }
        }
        let mut credit = Arc::clone(&slot.root);
        let mut projected = None;
        let mut last_binding;
        loop {
            let binding = credit.binding();
            last_binding = binding;
            let region = regions
                .iter()
                .position(|region| *region == binding.2)
                .unwrap();
            if !credit.active.load(Ordering::Acquire) {
                return Err(format!("inactive_owned_credit: ticket {}", binding.0));
            }
            let finished = credit.application_finished.load(Ordering::Acquire);
            if !finished {
                unapplied[region] += 1;
                projected.get_or_insert(binding);
            }
            let next = {
                let decision = credit.resolution.lock().unwrap();
                match &*decision {
                    AdmissionDecision::Pending => {
                        live[region] += 1;
                        if slot.terminal.is_some()
                            || (slot.holder, slot.region) != (binding.1, binding.2)
                        {
                            return Err(format!(
                                "pending_owner_mismatch: slot {index} {binding:?}"
                            ));
                        }
                        None
                    }
                    AdmissionDecision::Terminal(terminal) => {
                        if slot.terminal != Some(*terminal)
                            || (slot.holder, slot.region) != (binding.1, binding.2)
                        {
                            return Err(format!(
                                "terminal_owner_mismatch: slot {index} {binding:?} terminal={terminal:?}"
                            ));
                        }
                        pending_terminal |= !finished;
                        None
                    }
                    AdmissionDecision::HandedOff(next) => Some(Arc::clone(next)),
                }
            };
            match next {
                Some(next) => credit = next,
                None => break,
            }
        }
        if projected.is_none() && slot.original_id.is_none() {
            return Err(format!(
                "missing_original_reservation: retired slot {index}"
            ));
        }
        if let Some(id) = slot.original_id {
            let record = runtime
                .state
                .obligation(id)
                .ok_or_else(|| format!("missing_original_row: {id:?}"))?;
            let binding = projected.unwrap_or(last_binding);
            if (record.holder, record.region) != (binding.1, binding.2) {
                return Err(format!(
                    "arena_projection_owner: id={id:?} binding={binding:?} row={record:?}"
                ));
            }
            if projected.is_some() != record.is_pending() {
                return Err(format!(
                    "arena_projection_terminal: id={id:?} U={projected:?} row={record:?}"
                ));
            }
            if projected.is_none()
                && slot.terminal.map(ObligationResolution::state) != Some(record.state)
            {
                return Err(format!("arena_terminal_decision: id={id:?}"));
            }
        }
    }
    if live != expected_live {
        return Err(format!(
            "logical_live_count: actual={live:?} expected={expected_live:?}"
        ));
    }
    for (index, region) in regions.iter().enumerate() {
        let actual = runtime.state.region(*region).map_or((0, 0), |record| {
            (
                record.pending_obligations(),
                record.unapplied_obligation_count(),
            )
        });
        if actual != (live[index], unapplied[index]) {
            return Err(format!(
                "region_conservation: region={region:?} actual={actual:?} L={} U={}",
                live[index], unapplied[index]
            ));
        }
    }
    let stats = mailbox.stats();
    if stats.refused != 0 {
        return Err(format!("refused_actual_post: {stats:?}"));
    }
    if stats.posted.checked_sub(stats.applied) != Some(mailbox.len() as u64) {
        let code = if pending_terminal {
            "lost_terminal_post"
        } else {
            "lost_post"
        };
        return Err(format!("{code}: stats={stats:?} queued={}", mailbox.len()));
    }
    if unapplied == [0, 0] && mailbox.open_tickets() != 0 {
        return Err(format!(
            "retained_ticket_after_projection: {}",
            mailbox.open_tickets()
        ));
    }
    if runtime.state.obligations_iter().count() != original_ids.len() {
        return Err("arena_row_without_original_reservation".to_owned());
    }
    Ok(())
}

fn finite_orders(actions: &[FiniteAction]) -> Vec<Vec<FiniteAction>> {
    fn visit(actions: &mut [FiniteAction], index: usize, output: &mut Vec<Vec<FiniteAction>>) {
        if index == actions.len() {
            let mut reserved = [false; 2];
            let mut settled_source = false;
            for action in actions.iter() {
                match action {
                    FiniteAction::Reserve(slot) => reserved[*slot] = true,
                    FiniteAction::Settle(slot, _) if !reserved[*slot] => return,
                    FiniteAction::Settle(0, _) => settled_source = true,
                    FiniteAction::Handoff if !reserved[0] || settled_source => return,
                    FiniteAction::Complete(slot) if !reserved[*slot] => return,
                    FiniteAction::Close if !reserved[0] => return,
                    _ => {}
                }
            }
            output.push(actions.to_vec());
            return;
        }
        for next in index..actions.len() {
            actions.swap(index, next);
            visit(actions, index + 1, output);
            actions.swap(index, next);
        }
    }
    let mut output = Vec::new();
    visit(&mut actions.to_vec(), 0, &mut output);
    output
}

fn replay_finite_order(
    limits: [usize; 2],
    cross_region: bool,
    order: &[FiniteAction],
    coverage: &mut FiniteCoverage,
) {
    let (mut runtime, second_region, first_region, first, first_cx) =
        checked_child_holder(limits[0]);
    let second_owner = if cross_region {
        second_region
    } else {
        first_region
    };
    let (second, second_cx) = transfer_holder(&mut runtime, second_owner);
    let mut second_limits = runtime.state.region(second_region).unwrap().limits();
    second_limits.max_obligations = Some(limits[1]);
    runtime
        .state
        .region(second_region)
        .unwrap()
        .set_limits(second_limits);
    let regions = [first_region, second_region];
    let holders = [first, second];
    let contexts = [first_cx, second_cx];
    let original_regions = [first_region, second_owner];
    let mailbox = mailbox_of(&runtime);
    let mut tokens: [Option<ObligationToken>; 2] = [None, None];
    let mut owned: [Option<FiniteOwned>; 2] = [None, None];
    let mut alive = [true; 2];
    let mut closing = [false; 2];
    let history = format!("limits={limits:?} cross_region={cross_region} order={order:?}");
    check_finite_conservation(&runtime, &mailbox, regions, &mut owned, [false; 2]).unwrap();
    for (step, action) in order.iter().enumerate() {
        let live_in = |region: RegionId| {
            owned
                .iter()
                .flatten()
                .filter(|slot| slot.region == region && slot.terminal.is_none())
                .count()
        };
        match *action {
            FiniteAction::Reserve(slot) => {
                let region = regions
                    .iter()
                    .position(|region| *region == original_regions[slot])
                    .unwrap();
                let live = live_in(original_regions[slot]);
                let refusal = if closing[region] {
                    Some(ObligationAdmissionError::RegionClosed)
                } else if !alive[slot] {
                    Some(ObligationAdmissionError::HolderNotLive)
                } else if live == limits[region] {
                    Some(ObligationAdmissionError::LimitReached {
                        limit: limits[region],
                        live,
                    })
                } else {
                    None
                };
                let kind = if slot == 0 {
                    ObligationKind::Lease
                } else {
                    ObligationKind::SendPermit
                };
                let result = contexts[slot].try_register_obligation_checked(kind, holders[slot]);
                if let Some(expected) = refusal {
                    assert_eq!(result.unwrap_err(), expected, "{history} step={step}");
                    coverage.denied += 1;
                } else {
                    let token = result
                        .unwrap()
                        .expect("actual runtime must track an admitted slot");
                    owned[slot] = Some(FiniteOwned {
                        root: Arc::clone(token.admission.as_ref().unwrap()),
                        original_holder: holders[slot],
                        original_id: None,
                        holder: holders[slot],
                        region: original_regions[slot],
                        terminal: None,
                    });
                    tokens[slot] = Some(token);
                    coverage.admitted += 1;
                }
            }
            FiniteAction::ApplyOne => {
                let expected = usize::from(!mailbox.is_empty());
                let applied = runtime.state.drain_obligation_posts(1);
                assert_eq!(applied, expected, "{history} step={step}");
                coverage.applied += applied;
            }
            FiniteAction::Settle(slot, terminal) => {
                if let Some(token) = tokens[slot].take() {
                    let expected = owned[slot].as_mut().unwrap();
                    let wins = expected.terminal.is_none();
                    match terminal {
                        ObligationResolution::Commit => {
                            assert_eq!(token.commit(), wins, "{history} step={step}")
                        }
                        ObligationResolution::Abort(reason) => {
                            assert_eq!(token.abort(reason), wins, "{history} step={step}")
                        }
                        ObligationResolution::Leak => drop(token),
                    }
                    if wins {
                        expected.terminal = Some(terminal);
                    }
                }
            }
            FiniteAction::Handoff => {
                if let Some(token) = tokens[0].take() {
                    let destination = usize::from(cross_region);
                    let expected = owned[0].as_ref().unwrap();
                    let allowed = expected.terminal.is_none()
                        && alive[0]
                        && alive[1]
                        && !closing[destination]
                        && (expected.region == original_regions[1]
                            || live_in(original_regions[1]) < limits[destination]);
                    let original_ticket = token.ticket();
                    match token.try_transfer(&contexts[1]) {
                        Ok(token) => {
                            assert!(allowed, "unexpected handoff: {history} step={step}");
                            let expected = owned[0].as_mut().unwrap();
                            expected.holder = holders[1];
                            expected.region = original_regions[1];
                            tokens[0] = Some(token);
                            coverage.handed_off += 1;
                        }
                        Err(failure) => {
                            assert!(
                                !allowed,
                                "unexpected refusal {failure:?}: {history} step={step}"
                            );
                            let (reason, token) = failure.into_parts();
                            assert!(
                                matches!(
                                    reason,
                                    ObligationTransferError::SourceResolved
                                        | ObligationTransferError::SourceHolderNotLive
                                        | ObligationTransferError::DestinationCancelled
                                        | ObligationTransferError::Destination(
                                            ObligationAdmissionError::RegionClosed
                                                | ObligationAdmissionError::HolderNotLive
                                                | ObligationAdmissionError::LimitReached { .. }
                                        )
                                ),
                                "{reason:?}"
                            );
                            assert_eq!(token.ticket(), original_ticket);
                            assert_eq!(token.holder(), expected.holder);
                            tokens[0] = Some(token);
                            coverage.refused_handoffs += 1;
                        }
                    }
                }
            }
            FiniteAction::Complete(holder) => {
                if owned[0]
                    .as_ref()
                    .is_some_and(|slot| slot.terminal.is_none() && slot.holder == holders[1])
                    && holder == 0
                {
                    coverage.completed_transferred_source += 1;
                }
                for slot in owned.iter_mut().flatten() {
                    if slot.holder == holders[holder] && slot.terminal.is_none() {
                        slot.terminal = Some(ObligationResolution::Leak);
                        coverage.completed_live += 1;
                    }
                }
                complete_transfer_holder(&mut runtime, holders[holder]);
                alive[holder] = false;
            }
            FiniteAction::Close => {
                runtime.state.close_region_command(
                    first_region,
                    &crate::types::CancelReason::user("finite close"),
                );
                closing[0] = true;
                if runtime
                    .state
                    .region(first_region)
                    .is_some_and(|region| region.unapplied_obligation_count() != 0)
                {
                    // Co-occurrence only: a live holder and the region
                    // phase can independently prevent complete close.
                    assert!(!runtime.state.can_region_complete_close(first_region));
                    coverage.close_with_unapplied += 1;
                }
            }
        }
        let physical = [tokens[0].is_some(), tokens[1].is_some()];
        check_finite_conservation(&runtime, &mailbox, regions, &mut owned, physical)
            .unwrap_or_else(|error| panic!("{error}: {history} step={step} action={action:?}"));
        coverage.checks += 1;
    }
    for (index, token) in tokens.iter_mut().enumerate() {
        if let Some(token) = token.take() {
            let expected = owned[index].as_mut().unwrap();
            let wins = expected.terminal.is_none();
            assert_eq!(token.commit(), wins, "cleanup {history}");
            if wins {
                expected.terminal = Some(ObligationResolution::Commit);
            }
        }
    }
    for _ in 0..16 {
        if mailbox.is_empty() {
            break;
        }
        assert_eq!(runtime.state.drain_obligation_posts(1), 1);
        check_finite_conservation(&runtime, &mailbox, regions, &mut owned, [false; 2])
            .unwrap_or_else(|error| panic!("{error}: cleanup {history}"));
        coverage.checks += 1;
    }
    assert!(
        mailbox.is_empty(),
        "finite queue failed to drain: {history}"
    );
    for index in 0..2 {
        if alive[index] {
            complete_transfer_holder(&mut runtime, holders[index]);
        }
    }
    for region in regions {
        if runtime.state.region(region).is_some() {
            runtime.state.close_region_command(
                region,
                &crate::types::CancelReason::user("finite final close"),
            );
        }
        assert!(
            runtime.state.region(region).is_none(),
            "cleanup region {region:?}: {history}"
        );
    }
    check_finite_conservation(&runtime, &mailbox, regions, &mut owned, [false; 2])
        .unwrap_or_else(|error| panic!("{error}: final {history}"));
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert!(
        holders
            .iter()
            .all(|holder| runtime.state.task(*holder).is_none())
    );
    assert_eq!(mailbox.open_tickets(), 0);
    assert_eq!(mailbox.stats().posted, mailbox.stats().applied);
}

#[test]
fn checked_finite_actual_boundary_orders_conserve_original_lineages() {
    let families = [
        finite_orders(&[
            FiniteAction::Reserve(0),
            FiniteAction::Reserve(1),
            FiniteAction::ApplyOne,
            FiniteAction::Settle(0, ObligationResolution::Commit),
            FiniteAction::Settle(
                1,
                ObligationResolution::Abort(ObligationAbortReason::Explicit),
            ),
            FiniteAction::Close,
        ]),
        finite_orders(&[
            FiniteAction::Reserve(0),
            FiniteAction::Reserve(1),
            FiniteAction::Handoff,
            FiniteAction::ApplyOne,
            FiniteAction::Complete(0),
            FiniteAction::Settle(0, ObligationResolution::Commit),
        ]),
        finite_orders(&[
            FiniteAction::Reserve(0),
            FiniteAction::Reserve(1),
            FiniteAction::ApplyOne,
            FiniteAction::Settle(0, ObligationResolution::Leak),
            FiniteAction::Complete(1),
        ]),
    ];
    let mut coverage = FiniteCoverage::default();
    let mut replayed = 0;
    for cross_region in [false, true] {
        for first_limit in 0..=2 {
            for second_limit in 0..=2 {
                if !cross_region && first_limit != second_limit {
                    continue;
                }
                for family in &families {
                    for order in family {
                        replay_finite_order(
                            [first_limit, second_limit],
                            cross_region,
                            order,
                            &mut coverage,
                        );
                        replayed += 1;
                    }
                }
                eprintln!(
                    "finite conservation limits=[{first_limit},{second_limit}] cross_region={cross_region} replays={replayed} coverage={coverage:?}"
                );
            }
        }
    }
    assert_eq!(replayed, 12 * families.iter().map(Vec::len).sum::<usize>());
    assert!(coverage.admitted > 0 && coverage.denied > 0 && coverage.applied > 0);
    assert!(coverage.handed_off > 0 && coverage.refused_handoffs > 0);
    assert!(coverage.completed_live > 0 && coverage.completed_transferred_source > 0);
    assert!(coverage.close_with_unapplied > 0 && coverage.checks > replayed);
}

struct FiniteWithheldPost<'a> {
    mailbox: &'a ObligationMailbox,
    post: Option<QueuedObligationPost>,
}

impl<'a> FiniteWithheldPost<'a> {
    fn take(mailbox: &'a ObligationMailbox) -> Self {
        Self {
            mailbox,
            post: Some(mailbox.queue.pop().expect("genuine published receipt")),
        }
    }
}

impl Drop for FiniteWithheldPost<'_> {
    fn drop(&mut self) {
        if let Some(post) = self.post.take() {
            // Restore the same owned message, including its admission Arc;
            // do not mint a replacement or increment posted a second time.
            self.mailbox.queue.push(post);
        }
    }
}

fn finite_capture_physical_admission(mailbox: &ObligationMailbox, cx: &Cx) -> FiniteOwned {
    let receipt = FiniteWithheldPost::take(mailbox);
    let Some(QueuedObligationPost::Operation {
        post,
        admission: Some(credit),
    }) = &receipt.post
    else {
        panic!("checked physical permit must publish its actual owned Reserve")
    };
    assert_eq!(post.op, ObligationOp::Reserve);
    assert_eq!(post.holder, cx.task_id());
    assert_eq!(post.region, cx.region_id());
    assert_eq!(post.kind, ObligationKind::SendPermit);
    FiniteOwned {
        root: Arc::clone(credit),
        original_holder: cx.task_id(),
        original_id: None,
        holder: cx.task_id(),
        region: cx.region_id(),
        terminal: None,
    }
}

#[test]
fn checked_finite_checker_detects_actual_physical_admission_bypass() {
    for limit in [0, 1] {
        let (mut runtime, spare, region, holder, cx) = checked_child_holder(limit);
        let regions = [region, spare];
        let mailbox = mailbox_of(&runtime);
        let (sender, mut receiver) = crate::channel::mpsc::channel::<u64>(1);
        let mut owned = [None, None];
        let untracked = sender.try_reserve().unwrap();
        assert_eq!(sender.debug_counts(), (0, 1));
        let error =
            check_finite_conservation(&runtime, &mailbox, regions, &mut owned, [true, false])
                .unwrap_err();
        assert!(error.starts_with("missing_admission:"), "{error}");
        // This is an intentionally faulty adapter choice, not a claim that
        // the preserved legacy try_reserve API itself is incorrect.
        drop(untracked);
        assert_eq!(sender.debug_counts(), (0, 0));
        check_finite_conservation(&runtime, &mailbox, regions, &mut owned, [false; 2]).unwrap();
        match sender.try_reserve_checked(&cx) {
            Err(crate::channel::mpsc::CheckedSendError::Admission { error, value: () }) => {
                assert_eq!(limit, 0);
                assert_eq!(
                    error,
                    ObligationAdmissionError::LimitReached { limit: 0, live: 0 }
                );
                assert_eq!(sender.debug_counts(), (0, 0));
                assert_eq!(mailbox.stats().posted, 0);
            }
            Ok(permit) => {
                assert_eq!(limit, 1);
                assert_eq!(sender.debug_counts(), (0, 1));
                owned[0] = Some(finite_capture_physical_admission(&mailbox, &cx));
                check_finite_conservation(&runtime, &mailbox, regions, &mut owned, [true, false])
                    .unwrap();
                permit.try_send(73).unwrap();
                owned[0].as_mut().unwrap().terminal = Some(ObligationResolution::Commit);
                assert_eq!(receiver.try_recv().unwrap(), 73);
                assert_eq!(sender.debug_counts(), (0, 0));
                check_finite_conservation(&runtime, &mailbox, regions, &mut owned, [false; 2])
                    .unwrap();
                assert_eq!(runtime.state.drain_obligation_posts(2), 2);
                assert_eq!(mailbox.stats().reserved, 1);
                assert_eq!(mailbox.stats().committed, 1);
            }
            Err(error) => panic!("unexpected physical refusal: {error:?}"),
        }
        check_finite_conservation(&runtime, &mailbox, regions, &mut owned, [false; 2]).unwrap();
        complete_transfer_holder(&mut runtime, holder);
        for region in regions {
            runtime.state.close_region_command(
                region,
                &crate::types::CancelReason::user("physical conservation complete"),
            );
            assert!(runtime.state.region(region).is_none());
        }
        assert_eq!(runtime.state.pending_obligation_count(), 0);
        assert_eq!(mailbox.open_tickets(), 0);
        assert!(mailbox.is_empty());
        assert_eq!(runtime.state.leak_count(), 0);
        eprintln!(
            "finite physical quota={limit} planted={error} actual_payload_count={} final_physical={:?} stats={:?}",
            limit,
            sender.debug_counts(),
            mailbox.stats()
        );
    }
}

#[test]
fn checked_finite_checker_detects_and_restores_actual_withheld_terminal() {
    let (mut runtime, spare, region, holder, cx) = checked_child_holder(1);
    let regions = [region, spare];
    let mailbox = mailbox_of(&runtime);
    let (sender, mut receiver) = crate::channel::mpsc::channel::<u64>(1);
    let permit = sender.try_reserve_checked(&cx).unwrap();
    let mut owned = [Some(finite_capture_physical_admission(&mailbox, &cx)), None];
    assert_eq!(runtime.state.drain_obligation_posts(1), 1);
    check_finite_conservation(&runtime, &mailbox, regions, &mut owned, [true, false]).unwrap();
    let id = owned[0].as_ref().unwrap().original_id.unwrap();
    permit.try_send(91).unwrap();
    owned[0].as_mut().unwrap().terminal = Some(ObligationResolution::Commit);
    assert_eq!(receiver.try_recv().unwrap(), 91);
    assert_eq!(sender.debug_counts(), (0, 0));
    let withheld = FiniteWithheldPost::take(&mailbox);
    let Some(QueuedObligationPost::Operation {
        post,
        admission: Some(credit),
    }) = &withheld.post
    else {
        panic!("withheld message must be the real checked terminal")
    };
    assert_eq!(post.op, ObligationOp::Commit);
    assert!(Arc::ptr_eq(credit, &owned[0].as_ref().unwrap().root));
    assert_eq!(mailbox.len(), 0);
    assert_eq!(runtime.state.drain_obligation_posts(1), 0);
    let error =
        check_finite_conservation(&runtime, &mailbox, regions, &mut owned, [false; 2]).unwrap_err();
    assert!(error.starts_with("lost_terminal_post:"), "{error}");
    assert_eq!(
        runtime.state.region(region).unwrap().pending_obligations(),
        0
    );
    assert_eq!(
        runtime
            .state
            .region(region)
            .unwrap()
            .unapplied_obligation_count(),
        1
    );
    assert!(runtime.state.obligation(id).unwrap().is_pending());
    assert!(
        runtime.state.task(holder).is_some(),
        "no completion reconciliation before fault detection"
    );
    runtime.state.close_region_command(
        region,
        &crate::types::CancelReason::user("withheld terminal"),
    );
    assert!(!runtime.state.can_region_complete_close(region));
    assert_eq!(
        runtime
            .state
            .region(region)
            .unwrap()
            .unapplied_obligation_count(),
        1
    );
    assert!(runtime.state.obligation(id).unwrap().is_pending());
    assert!(
        check_finite_conservation(&runtime, &mailbox, regions, &mut owned, [false; 2])
            .unwrap_err()
            .starts_with("lost_terminal_post:")
    );
    // This is the real terminal-before-cleanup boundary: complete_task
    // records the outcome; task_completed later reconciles obligations
    // and unlinks the holder. Do not run that reconciliation while the
    // genuine receipt is withheld, because it would mask the fault.
    assert!(
        runtime
            .state
            .complete_task(holder, crate::types::Outcome::Ok(()))
    );
    assert!(runtime.state.task(holder).unwrap().state.is_terminal());
    let record = runtime.state.region(region).unwrap();
    assert_eq!(record.task_count(), 1);
    assert_eq!(record.child_count(), 0);
    assert_eq!(record.pending_obligations(), 0);
    assert_eq!(record.unapplied_obligation_count(), 1);
    assert!(!record.ready_to_finalize(&|task| {
        runtime
            .state
            .task(task)
            .is_some_and(|task| task.state.is_terminal())
    }));
    // This stronger full-close predicate remains false independently of
    // U because the terminal holder is still linked to the region.
    assert!(!runtime.state.can_region_complete_close(region));
    assert!(runtime.state.obligation(id).unwrap().is_pending());
    assert!(
        check_finite_conservation(&runtime, &mailbox, regions, &mut owned, [false; 2])
            .unwrap_err()
            .starts_with("lost_terminal_post:")
    );
    drop(withheld); // Restore the exact receipt before completion reconciliation.
    check_finite_conservation(&runtime, &mailbox, regions, &mut owned, [false; 2]).unwrap();
    assert_eq!(runtime.state.drain_obligation_posts(1), 1);
    check_finite_conservation(&runtime, &mailbox, regions, &mut owned, [false; 2]).unwrap();
    assert_eq!(
        runtime.state.obligation(id).unwrap().state,
        crate::record::ObligationState::Committed
    );
    assert_eq!(
        runtime
            .state
            .region(region)
            .unwrap()
            .unapplied_obligation_count(),
        0
    );
    assert_eq!(mailbox.stats().reserved, 1);
    assert_eq!(mailbox.stats().committed, 1);
    assert_eq!(mailbox.stats().posted, mailbox.stats().applied);
    assert!(runtime.state.task(holder).unwrap().state.is_terminal());
    let record = runtime.state.region(region).unwrap();
    assert_eq!(record.task_count(), 1);
    assert_eq!(record.child_count(), 0);
    assert_eq!(record.pending_obligations(), 0);
    // Same linked terminal holder, no children and L=0: applying the
    // actual Commit changed only U among ready_to_finalize's inputs.
    assert!(record.ready_to_finalize(&|task| {
        runtime
            .state
            .task(task)
            .is_some_and(|task| task.state.is_terminal())
    }));
    assert!(!runtime.state.can_region_complete_close(region));
    let _effects = runtime.state.task_completed(holder);
    assert!(runtime.state.task(holder).is_none());
    for region in regions {
        if runtime.state.region(region).is_some() {
            runtime.state.close_region_command(
                region,
                &crate::types::CancelReason::user("restored terminal complete"),
            );
        }
        assert!(runtime.state.region(region).is_none());
    }
    assert!(runtime.state.task(holder).is_none());
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert_eq!(runtime.state.leak_count(), 0);
    assert_eq!(mailbox.open_tickets(), 0);
    assert!(mailbox.is_empty());
    assert_eq!(sender.debug_counts(), (0, 0));
    eprintln!(
        "finite actual withheld terminal id={id:?} detected={error} restored_same_receipt=true ready_to_finalize_U1=false ready_to_finalize_U0=true complete_close_before_holder_cleanup=false payload=91 stats={:?}",
        mailbox.stats()
    );
}

#[test]
fn checked_transfer_full_same_region_keeps_one_id_age_and_holder_index() {
    for materialized in [false, true] {
        let (mut runtime, region, source, cx) = checked_holder(1);
        let (target, destination) = transfer_holder(&mut runtime, region);
        let mailbox = mailbox_of(&runtime);
        let token = cx
            .try_register_obligation_checked(ObligationKind::SendPermit, source)
            .unwrap()
            .unwrap();
        let old_ticket = token.ticket();
        if materialized {
            assert_eq!(runtime.state.drain_obligation_posts(1), 1);
        }
        let token = token.try_transfer(&destination).unwrap();
        let new_ticket = token.ticket();
        assert_ne!(new_ticket, old_ticket);
        assert_eq!((token.holder(), token.region()), (target, region));
        assert_eq!(
            runtime.state.region(region).unwrap().pending_obligations(),
            1
        );
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            2
        );
        assert!(matches!(
            cx.try_register_obligation_checked(ObligationKind::SendPermit, source),
            Err(ObligationAdmissionError::LimitReached { limit: 1, live: 1 })
        ));
        if !materialized {
            assert_eq!(runtime.state.drain_obligation_posts(1), 1);
        }
        let id = mailbox.tickets.lock().unwrap()[&old_ticket];
        let reserved_at = runtime.state.obligation(id).unwrap().reserved_at;
        assert_eq!(runtime.state.obligation(id).unwrap().holder, source);
        runtime.advance_time(700);
        assert!(
            runtime.now() > reserved_at,
            "handoff projection occurs after reservation"
        );
        assert_eq!(runtime.state.drain_obligation_posts(1), 1);
        assert_eq!(mailbox.tickets.lock().unwrap().get(&new_ticket), Some(&id));
        assert!(!mailbox.tickets.lock().unwrap().contains_key(&old_ticket));
        assert!(
            runtime
                .state
                .obligations
                .sorted_pending_ids_for_holder(source)
                .is_empty()
        );
        assert_eq!(
            runtime
                .state
                .obligations
                .sorted_pending_ids_for_holder(target)
                .as_slice(),
            &[id]
        );
        let record = runtime.state.obligation(id).unwrap();
        assert_eq!(
            (record.id, record.holder, record.region, record.reserved_at),
            (id, target, region, reserved_at)
        );
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            1
        );
        complete_transfer_holder(&mut runtime, source);
        assert!(runtime.state.obligation(id).unwrap().is_pending());
        assert_eq!(runtime.state.leak_count(), 0);
        assert!(token.commit());
        assert_eq!(
            runtime.state.region(region).unwrap().pending_obligations(),
            0
        );
        assert_eq!(runtime.state.drain_obligation_posts(64), 1);
        assert_eq!(
            runtime.state.obligation(id).unwrap().state,
            crate::record::ObligationState::Committed
        );
        assert_eq!(
            mailbox.stats(),
            ObligationMailboxStats {
                posted: 3,
                applied: 3,
                reserved: 1,
                committed: 1,
                ..Default::default()
            }
        );
        let messages = handoff_messages(&runtime);
        assert_eq!(messages.len(), 1);
        let event =
            crate::trace::TraceEvent::user_trace(0, crate::types::Time::ZERO, messages[0].clone());
        let handoff = crate::trace::event::decode_obligation_handoff(&event)
            .unwrap()
            .unwrap();
        assert_eq!(
            (
                handoff.id,
                handoff.source_ticket,
                handoff.destination_ticket
            ),
            (id, old_ticket, new_ticket)
        );
        assert_eq!(
            (
                handoff.source_holder,
                handoff.destination_holder,
                handoff.source_region,
                handoff.destination_region
            ),
            (source, target, region, region)
        );
        assert_eq!(mailbox.open_tickets(), 0);
        assert!(!mailbox.has_pending_handoffs());
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            0
        );
        eprintln!(
            "same-region transfer materialized={materialized} id={id:?} source={source:?} target={target:?} stats={:?}",
            mailbox.stats()
        );
    }
}

#[test]
fn checked_transfer_cross_region_refusal_returns_source_and_success_reuses_quota() {
    let (mut runtime, destination_region, source_region, source, cx) = checked_child_holder(1);
    let (target, destination) = transfer_holder(&mut runtime, destination_region);
    let mut limits = runtime.state.region(destination_region).unwrap().limits();
    limits.max_obligations = Some(0);
    runtime
        .state
        .region(destination_region)
        .unwrap()
        .set_limits(limits.clone());
    let mailbox = mailbox_of(&runtime);
    let token = cx
        .try_register_obligation_checked(ObligationKind::SendPermit, source)
        .unwrap()
        .unwrap();
    let ticket = token.ticket();
    let (reason, token) = token.try_transfer(&destination).unwrap_err().into_parts();
    assert_eq!(
        reason,
        ObligationTransferError::Destination(ObligationAdmissionError::LimitReached {
            limit: 0,
            live: 0
        })
    );
    assert_eq!(
        (token.ticket(), token.holder(), token.region()),
        (ticket, source, source_region)
    );
    assert_eq!(
        runtime
            .state
            .region(source_region)
            .unwrap()
            .pending_obligations(),
        1
    );
    assert_eq!(
        runtime
            .state
            .region(destination_region)
            .unwrap()
            .pending_obligations(),
        0
    );
    assert_eq!(
        runtime
            .state
            .region(destination_region)
            .unwrap()
            .unapplied_obligation_count(),
        0
    );
    assert_eq!(mailbox.len(), 1);
    limits.max_obligations = Some(1);
    runtime
        .state
        .region(destination_region)
        .unwrap()
        .set_limits(limits);
    let token = token.try_transfer(&destination).unwrap();
    assert_eq!(token.holder(), target);
    assert_eq!(
        runtime
            .state
            .region(source_region)
            .unwrap()
            .pending_obligations(),
        0
    );
    assert_eq!(
        runtime
            .state
            .region(source_region)
            .unwrap()
            .unapplied_obligation_count(),
        1
    );
    assert_eq!(
        runtime
            .state
            .region(destination_region)
            .unwrap()
            .pending_obligations(),
        1
    );
    let replacement = cx
        .try_register_obligation_checked(ObligationKind::SendPermit, source)
        .unwrap()
        .unwrap();
    assert!(replacement.abort(ObligationAbortReason::Explicit));
    assert!(token.commit());
    assert_eq!(runtime.state.drain_obligation_posts(64), 5);
    assert_eq!(
        mailbox.stats(),
        ObligationMailboxStats {
            posted: 5,
            applied: 5,
            reserved: 2,
            committed: 1,
            aborted: 1,
            ..Default::default()
        }
    );
    for region in [source_region, destination_region] {
        assert_eq!(
            runtime.state.region(region).unwrap().pending_obligations(),
            0
        );
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            0
        );
    }
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert_eq!(mailbox.open_tickets(), 0);
}

#[test]
fn checked_transfer_direct_completion_projects_unseen_chain_before_holder_retirement() {
    for destination_first in [false, true] {
        for materialized in [false, true] {
            let (mut runtime, region, source, cx) = checked_holder(1);
            let (middle, middle_cx) = transfer_holder(&mut runtime, region);
            let (target, destination) = transfer_holder(&mut runtime, region);
            let mailbox = mailbox_of(&runtime);
            let token = cx
                .try_register_obligation_checked(ObligationKind::SendPermit, source)
                .unwrap()
                .unwrap();
            if materialized {
                assert_eq!(runtime.state.drain_obligation_posts(1), 1);
            }
            let token = token
                .try_transfer(&middle_cx)
                .unwrap()
                .try_transfer(&destination)
                .unwrap();
            assert_eq!(
                runtime
                    .state
                    .region(region)
                    .unwrap()
                    .unapplied_obligation_count(),
                3
            );
            // No manual projection: both source-only and destination-first
            // direct bookkeeping must handle the accepted, queued chain.
            let first = if destination_first { target } else { source };
            complete_transfer_holder(&mut runtime, first);
            assert!(!mailbox.has_pending_handoffs());
            assert!(mailbox.is_empty());
            let records: Vec<_> = runtime.state.obligations_iter().map(|(_, r)| r).collect();
            assert_eq!(records.len(), 1);
            let id = records[0].id;
            assert_eq!(records[0].holder, target);
            assert_eq!(records[0].is_pending(), !destination_first);
            assert_eq!(runtime.state.leak_count(), u64::from(destination_first));
            assert_eq!(handoff_messages(&runtime).len(), 2);
            complete_transfer_holder(&mut runtime, middle);
            if !destination_first {
                assert!(runtime.state.obligation(id).unwrap().is_pending());
                complete_transfer_holder(&mut runtime, target);
            } else {
                complete_transfer_holder(&mut runtime, source);
            }
            assert!(
                !token.commit(),
                "retired destination already won the terminal"
            );
            assert_eq!(runtime.state.leak_count(), 1);
            assert_eq!(
                runtime.state.region(region).unwrap().pending_obligations(),
                0
            );
            assert_eq!(
                runtime
                    .state
                    .region(region)
                    .unwrap()
                    .unapplied_obligation_count(),
                0
            );
            assert_eq!(runtime.state.pending_obligation_count(), 0);
            assert_eq!(mailbox.open_tickets(), 0);
            assert_eq!(mailbox.stats().reserved, 1);
            assert_eq!(mailbox.stats().refused, 0);
            assert_eq!(mailbox.stats().posted, mailbox.stats().applied);
            eprintln!(
                "direct transfer completion destination_first={destination_first} materialized={materialized} id={id:?} leaks=1 stats={:?}",
                mailbox.stats()
            );
        }
    }
}

#[test]
fn checked_transfer_refuses_closed_retired_cross_runtime_and_terminal_authority() {
    for refusal in [
        "same",
        "closed",
        "retired",
        "cross_runtime",
        "terminal",
        "source_retired",
        "cancelled",
        "legacy",
    ] {
        let (mut runtime, target_region, region, source, cx) = checked_child_holder(1);
        let (target, destination) = transfer_holder(&mut runtime, target_region);
        let (other_runtime, _other_region, _other_holder, other_cx) = checked_holder(1);
        let mailbox = mailbox_of(&runtime);
        let token = if refusal == "legacy" {
            cx.try_register_obligation(ObligationKind::SendPermit, source)
                .unwrap()
        } else {
            cx.try_register_obligation_checked(ObligationKind::SendPermit, source)
                .unwrap()
                .unwrap()
        };
        let ticket = token.ticket();
        assert_eq!(runtime.state.drain_obligation_posts(1), 1);
        let id = mailbox.tickets.lock().unwrap()[&ticket];
        let expected = match refusal {
            "same" => ObligationTransferError::SameHolder,
            "closed" => {
                assert!(
                    runtime
                        .state
                        .region(target_region)
                        .unwrap()
                        .begin_close(None)
                );
                ObligationTransferError::Destination(ObligationAdmissionError::RegionClosed)
            }
            "retired" => {
                complete_transfer_holder(&mut runtime, target);
                let (replacement, _replacement_cx) = transfer_holder(&mut runtime, target_region);
                assert_eq!(
                    replacement.arena_index().index(),
                    target.arena_index().index()
                );
                assert_ne!(
                    replacement, target,
                    "same slot has a fresh holder generation"
                );
                ObligationTransferError::Destination(ObligationAdmissionError::HolderNotLive)
            }
            "cancelled" => {
                destination.set_cancel_requested(true);
                ObligationTransferError::DestinationCancelled
            }
            "legacy" => ObligationTransferError::SourceNotChecked,
            "cross_runtime" => ObligationTransferError::DifferentRuntime,
            "terminal" => {
                runtime.state.commit_obligation(id).unwrap();
                ObligationTransferError::SourceResolved
            }
            "source_retired" => {
                complete_transfer_holder(&mut runtime, source);
                ObligationTransferError::SourceHolderNotLive
            }
            _ => unreachable!(),
        };
        let destination = match refusal {
            "same" => &cx,
            "cross_runtime" => &other_cx,
            _ => &destination,
        };
        let (reason, token) = token.try_transfer(destination).unwrap_err().into_parts();
        assert_eq!(reason, expected, "{refusal}");
        assert_eq!(
            (token.ticket(), token.holder(), token.region()),
            (ticket, source, region)
        );
        assert_eq!(
            token.commit(),
            !matches!(refusal, "terminal" | "source_retired")
        );
        assert_eq!(
            runtime.state.drain_obligation_posts(64),
            usize::from(!matches!(refusal, "terminal" | "source_retired"))
        );
        assert_eq!(runtime.state.pending_obligation_count(), 0);
        assert_eq!(
            runtime.state.region(region).unwrap().pending_obligations(),
            0
        );
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            0
        );
        assert_eq!(mailbox.open_tickets(), 0);
        assert_eq!(mailbox.stats().refused, 0);
        assert!(handoff_messages(&runtime).is_empty());
        drop(other_runtime);
    }
}

#[test]
fn checked_transfer_closing_source_discharges_and_plain_move_retains_liability() {
    let (mut runtime, target_region, source_region, source, cx) = checked_child_holder(1);
    let (target, destination) = transfer_holder(&mut runtime, target_region);
    let mailbox = mailbox_of(&runtime);
    let token = cx
        .try_register_obligation_checked(ObligationKind::SendPermit, source)
        .unwrap()
        .unwrap();
    assert!(
        runtime
            .state
            .region(source_region)
            .unwrap()
            .begin_close(None)
    );
    let token = token.try_transfer(&destination).unwrap();
    assert_eq!(token.holder(), target);
    assert!(token.abort(ObligationAbortReason::Explicit));
    assert_eq!(runtime.state.drain_obligation_posts(64), 3);
    assert_eq!(mailbox.stats().aborted, 1);
    assert_eq!(mailbox.stats().refused, 0);
    assert_eq!(
        runtime
            .state
            .region(source_region)
            .unwrap()
            .pending_obligations(),
        0
    );
    assert_eq!(
        runtime
            .state
            .region(source_region)
            .unwrap()
            .unapplied_obligation_count(),
        0
    );
    // A plain consuming move does not perform a handoff or change liability.
    let token = destination
        .try_register_obligation_checked(ObligationKind::SendPermit, target)
        .unwrap()
        .unwrap();
    let moved = token;
    assert_eq!(moved.holder(), target);
    assert_eq!(runtime.state.drain_obligation_posts(1), 1);
    complete_transfer_holder(&mut runtime, source);
    assert_eq!(runtime.state.leak_count(), 0);
    complete_transfer_holder(&mut runtime, target);
    assert!(!moved.commit());
    assert_eq!(runtime.state.leak_count(), 1);
    assert_eq!(mailbox.open_tickets(), 0);
    assert_eq!(handoff_messages(&runtime).len(), 1);
}

#[test]
fn checked_transfer_notify_unwind_aborts_destination_once_without_secondary_notify() {
    for materialized in [false, true] {
        let (mut runtime, region, source, cx) = checked_holder(1);
        let (_target, destination) = transfer_holder(&mut runtime, region);
        let mailbox = mailbox_of(&runtime);
        let token = cx
            .try_register_obligation_checked(ObligationKind::SendPermit, source)
            .unwrap()
            .unwrap();
        if materialized {
            assert_eq!(runtime.state.drain_obligation_posts(1), 1);
        }
        let liveness = Arc::new(());
        let notifications = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&notifications);
        let gateway = Arc::new(ObligationGateway::new(
            Arc::clone(&mailbox),
            Arc::new(move || {
                observed.fetch_add(1, Ordering::SeqCst);
                panic!("handoff notifier primary");
            }),
            Arc::downgrade(&liveness),
        ));
        let destination = destination.with_obligation_gateway(Some(gateway), None);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _transferred = token.try_transfer(&destination).unwrap();
        }))
        .expect_err("accepted handoff invokes the actual notifier");
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"handoff notifier primary")
        );
        assert_eq!(
            notifications.load(Ordering::SeqCst),
            1,
            "cleanup never invokes a secondary notifier"
        );
        assert_eq!(
            runtime.state.region(region).unwrap().pending_obligations(),
            0
        );
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            2
        );
        assert_eq!(
            runtime.state.drain_obligation_posts(64),
            3 - usize::from(materialized)
        );
        assert_eq!(
            mailbox.stats(),
            ObligationMailboxStats {
                posted: 3,
                applied: 3,
                reserved: 1,
                aborted: 1,
                ..Default::default()
            }
        );
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            0
        );
        assert_eq!(mailbox.open_tickets(), 0);
        assert_eq!(handoff_messages(&runtime).len(), 1);
    }
}

#[test]
fn checked_transfer_late_settlement_after_runtime_drop_retires_predecessor_tickets() {
    for materialized in [false, true] {
        for terminal in ["commit", "abort", "drop"] {
            let (mut runtime, region, source, cx) = checked_holder(1);
            let (_middle, middle_cx) = transfer_holder(&mut runtime, region);
            let (_target, destination) = transfer_holder(&mut runtime, region);
            let mailbox = mailbox_of(&runtime);
            let token = cx
                .try_register_obligation_checked(ObligationKind::SendPermit, source)
                .unwrap()
                .unwrap();
            let source_credit = Arc::clone(token.admission.as_ref().unwrap());
            if materialized {
                assert_eq!(runtime.state.drain_obligation_posts(1), 1);
            }
            let token = token.try_transfer(&middle_cx).unwrap();
            let middle_credit = Arc::clone(token.admission.as_ref().unwrap());
            let token = token.try_transfer(&destination).unwrap();
            let destination_credit = Arc::clone(token.admission.as_ref().unwrap());
            assert_eq!(mailbox.open_tickets(), usize::from(materialized));
            let before = mailbox.stats();
            drop(runtime);
            match terminal {
                "commit" => assert!(!token.commit()),
                "abort" => assert!(!token.abort(ObligationAbortReason::Explicit)),
                "drop" => drop(token),
                _ => unreachable!(),
            }
            assert_eq!(mailbox.open_tickets(), 0);
            for credit in [&source_credit, &middle_credit, &destination_credit] {
                assert!(credit.application_finished.load(Ordering::Acquire));
            }
            assert_eq!(
                mailbox.stats(),
                before,
                "a retired runtime applied no new receipts"
            );
            assert_eq!(mailbox.len(), 3 - usize::from(materialized));
        }
    }
}

#[test]
fn checked_transfer_native_external_and_sharded_completion_use_actual_holder_tables() {
    use crate::runtime::scheduler::three_lane::ThreeLaneScheduler;
    use crate::runtime::state::{AdmissionRegionTarget, AdmissionTaskTarget};
    use crate::sync::ContendedMutex;
    for sharded in [false, true] {
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::spawn(move || {
            let state = Arc::new(ContendedMutex::new("transfer_state", RuntimeState::new()));
            let mailbox = Arc::new(ObligationMailbox::new());
            let liveness = Arc::new(());
            let output = Arc::new(Mutex::new(None::<ObligationToken>));
            let received = Arc::clone(&output);
            let (tasks, shards, region, source, target, mut source_join, mut target_join, effects) = {
                let mut runtime = state.lock().unwrap();
                runtime.set_obligation_leak_response(ObligationLeakResponse::Silent);
                runtime.set_obligation_gateway(Arc::new(ObligationGateway::new(
                    Arc::clone(&mailbox),
                    Arc::new(|| {}),
                    Arc::downgrade(&liveness),
                )));
                let shards = sharded.then(|| {
                    Arc::new(crate::runtime::sharded_state::ShardedState::new(
                        runtime.trace_handle(),
                        runtime.metrics_provider(),
                        runtime.sharded_construction_config(),
                    ))
                });
                let tasks = if let Some(shards) = &shards {
                    runtime.install_shard_tables(Arc::clone(shards));
                    Arc::clone(&shards.tasks)
                } else {
                    Arc::new(ContendedMutex::new(
                        "transfer_external_tasks",
                        crate::runtime::TaskTable::new(),
                    ))
                };
                let region = runtime.create_root_region(Budget::INFINITE);
                assert!(runtime.set_region_limits(
                    region,
                    crate::record::region::RegionLimits {
                        max_obligations: Some(1),
                        ..crate::record::region::RegionLimits::UNLIMITED
                    }
                ));
                let mut table = AdmissionTaskTarget::External(tasks.lock().unwrap());
                let (source, source_join, source_effects) = runtime
                    .create_task_with_deferred_spawn_effects_in(
                        region,
                        Budget::INFINITE,
                        async { 41_u32 },
                        &mut table,
                        &AdmissionRegionTarget::Embedded,
                    )
                    .unwrap();
                let (target, target_join, target_effects) = runtime
                    .create_task_with_deferred_spawn_effects_in(
                        region,
                        Budget::INFINITE,
                        async move {
                            let cx = Cx::current().expect("actual native destination poll");
                            let token = received
                                .lock()
                                .unwrap()
                                .take()
                                .expect("accepted handoff delivered");
                            assert_eq!(token.holder(), cx.task_id());
                            assert!(token.commit());
                            73_u32
                        },
                        &mut table,
                        &AdmissionRegionTarget::Embedded,
                    )
                    .unwrap();
                drop(table);
                assert!(runtime.tasks.is_empty());
                (
                    tasks,
                    shards,
                    region,
                    source,
                    target,
                    source_join,
                    target_join,
                    [source_effects, target_effects],
                )
            };
            for effect in effects {
                effect.dispatch();
            }
            let source_cx = tasks
                .lock()
                .unwrap()
                .task(source)
                .unwrap()
                .cx
                .clone()
                .unwrap();
            let destination = tasks
                .lock()
                .unwrap()
                .task(target)
                .unwrap()
                .cx
                .clone()
                .unwrap();
            let token = source_cx
                .try_register_obligation_checked(ObligationKind::SendPermit, source)
                .unwrap()
                .unwrap()
                .try_transfer(&destination)
                .unwrap();
            let ticket = token.ticket();
            *output.lock().unwrap() = Some(token);
            assert_eq!(
                mailbox.len(),
                2,
                "no projection before actual source completion"
            );
            let mut scheduler = ThreeLaneScheduler::new_with_options_and_task_table(
                1,
                &state,
                Some(Arc::clone(&tasks)),
                16,
                false,
                32,
            );
            let mut worker = scheduler.take_workers().remove(0);
            worker.execute(source);
            assert_eq!(source_join.try_join().unwrap(), Some(41));
            assert!(tasks.lock().unwrap().task(source).is_none());
            assert!(tasks.lock().unwrap().task(target).is_some());
            assert_eq!(mailbox.stats().reserved, 1);
            let id = mailbox.tickets.lock().unwrap()[&ticket];
            {
                let runtime = state.lock().unwrap();
                assert!(runtime.tasks.is_empty());
                assert_eq!(runtime.leak_count(), 0);
                assert_eq!(runtime.region(region).unwrap().pending_obligations(), 1);
                if let Some(shards) = &shards {
                    assert!(runtime.obligations.is_empty());
                    let obligations = shards.obligations.lock().unwrap();
                    assert_eq!(
                        obligations.sorted_pending_ids_for_holder(target).as_slice(),
                        &[id]
                    );
                    assert!(obligations.sorted_pending_ids_for_holder(source).is_empty());
                } else {
                    assert_eq!(
                        runtime
                            .obligations
                            .sorted_pending_ids_for_holder(target)
                            .as_slice(),
                        &[id]
                    );
                    assert!(
                        runtime
                            .obligations
                            .sorted_pending_ids_for_holder(source)
                            .is_empty()
                    );
                }
            }
            worker.execute(target);
            assert_eq!(target_join.try_join().unwrap(), Some(73));
            drop(worker);
            assert!(tasks.lock().unwrap().is_empty());
            assert_eq!(tasks.lock().unwrap().stored_future_count(), 0);
            let runtime = state.lock().unwrap();
            assert!(runtime.tasks.is_empty());
            assert_eq!(runtime.region(region).unwrap().pending_obligations(), 0);
            assert_eq!(
                runtime.region(region).unwrap().unapplied_obligation_count(),
                0
            );
            assert_eq!(runtime.leak_count(), 0);
            let terminal = if let Some(shards) = &shards {
                shards
                    .obligations
                    .lock()
                    .unwrap()
                    .get(id.arena_index())
                    .unwrap()
                    .state
            } else {
                runtime.obligation(id).unwrap().state
            };
            assert_eq!(terminal, crate::record::ObligationState::Committed);
            assert_eq!(mailbox.open_tickets(), 0);
            assert!(mailbox.is_empty());
            assert_eq!(
                mailbox.stats(),
                ObligationMailboxStats {
                    posted: 3,
                    applied: 3,
                    reserved: 1,
                    committed: 1,
                    ..Default::default()
                }
            );
            assert!(matches!(
                destination.try_register_obligation_checked(ObligationKind::SendPermit, target),
                Err(ObligationAdmissionError::HolderNotLive)
            ));
            eprintln!(
                "native checked transfer sharded={sharded} id={id:?} source={source:?} target={target:?} results=41,73 stats={:?}",
                mailbox.stats()
            );
            done_tx.send(()).unwrap();
        });
        done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap_or_else(|error| panic!("native transfer sharded={sharded}: {error}"));
        thread.join().expect("native transfer assertions complete");
    }
}

#[test]
fn checked_transfer_and_source_retirement_each_win_before_initial_projection() {
    for transfer_first in [false, true] {
        let (mut runtime, region, source, cx) = checked_holder(1);
        let (target, destination) = transfer_holder(&mut runtime, region);
        let mailbox = mailbox_of(&runtime);
        let token = cx
            .try_register_obligation_checked(ObligationKind::Lease, source)
            .unwrap()
            .unwrap();
        assert_eq!(mailbox.stats().applied, 0);
        if transfer_first {
            let token = token.try_transfer(&destination).unwrap();
            complete_transfer_holder(&mut runtime, source);
            assert_eq!(runtime.state.leak_count(), 0);
            assert_eq!(token.holder(), target);
            assert!(token.commit());
            assert_eq!(runtime.state.drain_obligation_posts(64), 1);
        } else {
            complete_transfer_holder(&mut runtime, source);
            assert_eq!(
                mailbox.stats().reserved,
                1,
                "unseen acceptance materialized before audit"
            );
            assert_eq!(runtime.state.leak_count(), 1);
            let (reason, token) = token.try_transfer(&destination).unwrap_err().into_parts();
            assert_eq!(reason, ObligationTransferError::SourceHolderNotLive);
            assert_eq!(token.holder(), source);
            assert!(
                !token.commit(),
                "retirement already settled original liability"
            );
        }
        assert_eq!(
            runtime.state.region(region).unwrap().pending_obligations(),
            0
        );
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            0
        );
        assert_eq!(runtime.state.pending_obligation_count(), 0);
        assert_eq!(mailbox.open_tickets(), 0);
        assert_eq!(mailbox.stats().refused, 0);
        assert!(mailbox.is_empty());
        assert!(!mailbox.has_pending_ownership_projection());
        assert_eq!(
            handoff_messages(&runtime).len(),
            usize::from(transfer_first)
        );
        eprintln!(
            "unprojected source race transfer_first={transfer_first} holder={source:?} target={target:?} stats={:?}",
            mailbox.stats()
        );
    }
}

#[test]
fn checked_transfer_direct_id_settlement_reconciles_return_handoff_once() {
    for terminal in ["commit", "abort", "leak", "drop"] {
        let (mut runtime, region, source, cx) = checked_holder(1);
        let (middle, middle_cx) = transfer_holder(&mut runtime, region);
        let mailbox = mailbox_of(&runtime);
        let token = cx
            .try_register_obligation_checked(ObligationKind::Lease, source)
            .unwrap()
            .unwrap();
        let first_ticket = token.ticket();
        assert_eq!(runtime.state.drain_obligation_posts(1), 1);
        let id = mailbox.tickets.lock().unwrap()[&first_ticket];
        let reserved_at = runtime.state.obligation(id).unwrap().reserved_at;
        let token = token
            .try_transfer(&middle_cx)
            .unwrap()
            .try_transfer(&cx)
            .unwrap();
        runtime.advance_time(1_900);
        let expected = match terminal {
            "commit" => {
                assert_eq!(runtime.state.commit_obligation(id).unwrap(), 1_900);
                assert!(!token.commit());
                crate::record::ObligationState::Committed
            }
            "abort" => {
                assert_eq!(
                    runtime
                        .state
                        .abort_obligation(id, ObligationAbortReason::Explicit)
                        .unwrap(),
                    1_900
                );
                assert!(!token.abort(ObligationAbortReason::Cancel));
                crate::record::ObligationState::Aborted
            }
            "leak" => {
                runtime.state.report_obligation_leak(id).unwrap();
                assert!(!token.commit());
                crate::record::ObligationState::Leaked
            }
            "drop" => {
                drop(token);
                crate::record::ObligationState::Leaked
            }
            _ => unreachable!(),
        };
        assert_eq!(
            runtime.state.drain_obligation_posts(64),
            2 + usize::from(terminal == "drop")
        );
        let record = runtime.state.obligation(id).unwrap();
        assert_eq!(
            (
                record.holder,
                record.region,
                record.reserved_at,
                record.state
            ),
            (source, region, reserved_at, expected)
        );
        assert!(
            runtime
                .state
                .obligations
                .sorted_pending_ids_for_holder(middle)
                .is_empty()
        );
        assert!(
            runtime
                .state
                .obligations
                .sorted_pending_ids_for_holder(source)
                .is_empty()
        );
        assert_eq!(runtime.state.obligations_len(), 1);
        assert_eq!(
            runtime.state.region(region).unwrap().pending_obligations(),
            0
        );
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            0
        );
        assert_eq!(
            runtime.state.leak_count(),
            u64::from(matches!(terminal, "leak" | "drop"))
        );
        assert_eq!(mailbox.stats().refused, 0);
        assert_eq!(mailbox.stats().reserved, 1);
        assert_eq!(mailbox.stats().posted, mailbox.stats().applied);
        assert_eq!(mailbox.open_tickets(), 0);
        assert_eq!(
            handoff_messages(&runtime).len(),
            2,
            "late receipts do not duplicate lineage"
        );
    }
}

#[test]
fn checked_transfer_opposite_region_gates_make_bounded_concurrent_progress() {
    let (mut runtime, second_region, first_region, first, first_cx) = checked_child_holder(2);
    let (second, second_cx) = transfer_holder(&mut runtime, second_region);
    assert!(runtime.state.set_region_limits(
        second_region,
        crate::record::region::RegionLimits {
            max_obligations: Some(2),
            ..crate::record::region::RegionLimits::UNLIMITED
        }
    ));
    let mailbox = mailbox_of(&runtime);
    let first_token = first_cx
        .try_register_obligation_checked(ObligationKind::Lease, first)
        .unwrap()
        .unwrap();
    let second_token = second_cx
        .try_register_obligation_checked(ObligationKind::Lease, second)
        .unwrap()
        .unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let first_barrier = Arc::clone(&barrier);
    let (first_tx, first_rx) = std::sync::mpsc::sync_channel(1);
    let (second_tx, second_rx) = std::sync::mpsc::sync_channel(1);
    let first_thread = std::thread::spawn(move || {
        first_barrier.wait();
        first_tx.send(first_token.try_transfer(&second_cx)).unwrap();
    });
    let second_thread = std::thread::spawn(move || {
        barrier.wait();
        second_tx
            .send(second_token.try_transfer(&first_cx))
            .unwrap();
    });
    let first_token = first_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("first ordered region gate completes")
        .unwrap();
    let second_token = second_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("opposite ordered region gate completes")
        .unwrap();
    first_thread.join().unwrap();
    second_thread.join().unwrap();
    assert_eq!(first_token.holder(), second);
    assert_eq!(second_token.holder(), first);
    for region in [first_region, second_region] {
        assert_eq!(
            runtime.state.region(region).unwrap().pending_obligations(),
            1
        );
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            2
        );
    }
    assert!(first_token.commit());
    assert!(second_token.commit());
    assert_eq!(runtime.state.drain_obligation_posts(64), 6);
    assert_eq!(
        mailbox.stats(),
        ObligationMailboxStats {
            posted: 6,
            applied: 6,
            reserved: 2,
            committed: 2,
            ..Default::default()
        }
    );
    assert_eq!(handoff_messages(&runtime).len(), 2);
    assert_eq!(mailbox.open_tickets(), 0);
    for region in [first_region, second_region] {
        assert_eq!(
            runtime.state.region(region).unwrap().pending_obligations(),
            0
        );
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            0
        );
    }
}

#[test]
fn checked_transfer_actual_lab_run_closes_source_and_accepts_destination_terminal() {
    for cross_region in [false, true] {
        let mut runtime = lab();
        let root = runtime.state.create_root_region(Budget::INFINITE);
        let source_region = runtime
            .state
            .create_child_region(root, Budget::INFINITE)
            .unwrap();
        let destination_region = if cross_region { root } else { source_region };
        let delivery = Arc::new(Mutex::new(None::<ObligationToken>));
        let received = Arc::clone(&delivery);
        let (release_destination, mut destination_gate) = crate::channel::mpsc::channel::<()>(1);
        let (destination, mut destination_join) = runtime
            .state
            .create_task(destination_region, Budget::INFINITE, async move {
                let cx = Cx::current().expect("Lab polls real destination context");
                destination_gate.recv(&cx).await.unwrap();
                let token = received
                    .lock()
                    .unwrap()
                    .take()
                    .expect("accepted token delivered");
                assert_eq!(token.holder(), cx.task_id());
                assert!(token.commit());
                73_u32
            })
            .unwrap();
        let destination_cx = runtime.state.task(destination).unwrap().cx.clone().unwrap();
        // Spawn witnesses admission. This scenario additionally parks
        // the actual destination on a receiver before transferring;
        // its later progress must come from the channel's real wakeup.
        runtime.scheduler.lock().schedule(destination, 0);
        assert!(runtime.run_until_idle() > 0);
        assert_eq!(destination_join.try_join().unwrap(), None);
        assert_eq!(
            release_destination
                .telemetry_snapshot(2801)
                .recv_waiter_count,
            1
        );
        assert!(runtime.state.trace_handle().snapshot().iter().any(|event| {
            event.kind == TraceEventKind::Spawn
                && matches!(event.data, crate::trace::TraceData::Task { task, region, .. }
                        if task == destination && region == destination_region)
        }));
        let (source, mut source_join) = runtime
            .state
            .create_task(source_region, Budget::INFINITE, async move {
                let cx = Cx::current().expect("Lab polls real source context");
                let token = cx
                    .try_register_obligation_checked(ObligationKind::Lease, cx.task_id())
                    .unwrap()
                    .unwrap()
                    .try_transfer(&destination_cx)
                    .unwrap();
                *delivery.lock().unwrap() = Some(token);
                41_u32
            })
            .unwrap();
        runtime.scheduler.lock().schedule(source, 0);
        assert!(runtime.run_until_idle() > 0);
        assert_eq!(source_join.try_join().unwrap(), Some(41));
        assert!(runtime.state.task(source).is_none());
        assert!(runtime.state.task(destination).is_some());
        assert_eq!(
            runtime
                .state
                .obligations
                .sorted_pending_ids_for_holder(destination)
                .len(),
            1
        );
        if cross_region {
            runtime.state.close_region_command(
                source_region,
                &crate::types::CancelReason::user("source transferred"),
            );
            assert!(runtime.state.region(source_region).is_none());
        }
        let before = crate::trace::refinement_firewall::check_refinement_firewall(
            &runtime.state.trace_handle().snapshot(),
        );
        assert!(
            before.first_violation.is_none(),
            "source completion/close after handoff: {before:?}"
        );
        release_destination.try_send(()).unwrap();
        let report = runtime.run_until_quiescent_with_report();
        assert_eq!(destination_join.try_join().unwrap(), Some(73));
        assert_eq!(
            release_destination
                .telemetry_snapshot(2801)
                .recv_waiter_count,
            0
        );
        assert_eq!(release_destination.debug_counts(), (0, 0));
        assert!(
            report.lab_test_passed(),
            "actual transfer Lab report: {report:?}"
        );
        assert!(report.refinement_firewall_rule_id.is_none());
        assert!(!report.refinement_firewall_skipped_due_to_trace_truncation);
        assert_eq!(runtime.state.leak_count(), 0);
        assert_eq!(mailbox_of(&runtime).stats().reserved, 1);
        assert_eq!(mailbox_of(&runtime).stats().committed, 1);
        assert_eq!(mailbox_of(&runtime).stats().refused, 0);
        assert_eq!(handoff_messages(&runtime).len(), 1);
        eprintln!(
            "actual Lab handoff cross_region={cross_region} source={source:?} destination={destination:?} results=41,73 report={}",
            report.to_json()
        );
    }
}

#[test]
fn checked_transfer_created_destination_has_complete_trace_before_observer_dispatch() {
    for deferred in [false, true] {
        for cross_region in [false, true] {
            let mut runtime = lab();
            let root = runtime.state.create_root_region(Budget::INFINITE);
            let source_region = runtime
                .state
                .create_child_region(root, Budget::INFINITE)
                .unwrap();
            let destination_region = if cross_region { root } else { source_region };
            let delivery = Arc::new(Mutex::new(None::<ObligationToken>));
            let received = Arc::clone(&delivery);
            let destination_polls = Arc::new(AtomicUsize::new(0));
            let polled = Arc::clone(&destination_polls);
            let destination_future = async move {
                polled.fetch_add(1, Ordering::SeqCst);
                let cx = Cx::current().expect("actual destination first poll");
                let token = received.lock().unwrap().take().unwrap();
                assert_eq!(token.holder(), cx.task_id());
                assert_eq!(token.region(), cx.region_id());
                assert!(token.commit());
                73_u32
            };
            let (destination, mut destination_join, mut observer) = if deferred {
                let (task, handle, effects) = runtime
                    .state
                    .create_task_with_deferred_spawn_effects(
                        destination_region,
                        Budget::INFINITE,
                        destination_future,
                    )
                    .unwrap();
                (task, handle, Some(effects))
            } else {
                let (task, handle) = runtime
                    .state
                    .create_task(destination_region, Budget::INFINITE, destination_future)
                    .unwrap();
                (task, handle, None)
            };
            let destination_cx = runtime.state.task(destination).unwrap().cx.clone().unwrap();
            let destination_logical_time = destination_cx.logical_now();
            let spawns = |events: &[crate::trace::TraceEvent], task| {
                events
                        .iter()
                        .filter(|event| {
                            event.kind == TraceEventKind::Spawn
                                && matches!(event.data, crate::trace::TraceData::Task { task: actual, .. }
                                    if actual == task)
                        })
                        .cloned()
                        .collect::<Vec<_>>()
            };
            let destination_spawn = spawns(&runtime.state.trace_handle().snapshot(), destination);
            assert_eq!(destination_spawn.len(), 1, "admission is already witnessed");
            assert_eq!(
                destination_spawn[0].data,
                crate::trace::TraceData::Task {
                    task: destination,
                    region: destination_region,
                }
            );
            assert_eq!(
                destination_spawn[0].logical_time,
                Some(destination_logical_time)
            );
            let (source, mut source_join) = runtime
                .state
                .create_task(source_region, Budget::INFINITE, async move {
                    let cx = Cx::current().expect("actual source transfer poll");
                    let token = cx
                        .try_register_obligation_checked(ObligationKind::Lease, cx.task_id())
                        .unwrap()
                        .unwrap()
                        .try_transfer(&destination_cx)
                        .unwrap();
                    *delivery.lock().unwrap() = Some(token);
                    41_u32
                })
                .unwrap();
            let source_logical_time = runtime
                .state
                .task(source)
                .unwrap()
                .cx
                .as_ref()
                .unwrap()
                .logical_now();
            let source_spawn = spawns(&runtime.state.trace_handle().snapshot(), source);
            assert_eq!(source_spawn.len(), 1);
            assert_eq!(source_spawn[0].logical_time, Some(source_logical_time));
            assert_eq!(
                source_spawn[0].data,
                crate::trace::TraceData::Task {
                    task: source,
                    region: source_region
                }
            );
            runtime.scheduler.lock().schedule(source, 0);
            assert!(runtime.run_until_idle() > 0);
            assert_eq!(source_join.try_join().unwrap(), Some(41));
            assert!(runtime.state.task(source).is_none());
            assert!(matches!(
                runtime.state.task(destination).unwrap().state,
                crate::record::task::TaskState::Created
            ));
            assert_eq!(destination_polls.load(Ordering::SeqCst), 0);
            assert_eq!(destination_join.try_join().unwrap(), None);
            assert_eq!(
                observer.is_some(),
                deferred,
                "observer remains undispatched"
            );

            let prefix = runtime.state.trace_handle().snapshot();
            let reservations: Vec<_> = prefix
                .iter()
                .filter_map(|event| {
                    if event.kind == TraceEventKind::ObligationReserve {
                        if let crate::trace::TraceData::Obligation {
                            obligation,
                            task,
                            region,
                            kind,
                            ..
                        } = event.data
                        {
                            assert_eq!(
                                (task, region, kind),
                                (source, source_region, ObligationKind::Lease)
                            );
                            return Some(obligation);
                        }
                    }
                    None
                })
                .collect();
            assert_eq!(reservations.len(), 1);
            let original_id = reservations[0];
            let record = runtime.state.obligation(original_id).unwrap();
            let reserved_at = record.reserved_at;
            assert!(record.is_pending());
            assert_eq!(
                (record.holder, record.region),
                (destination, destination_region)
            );
            let handoffs: Vec<_> = prefix
                .iter()
                .filter_map(|event| crate::trace::event::decode_obligation_handoff(event).unwrap())
                .collect();
            assert_eq!(handoffs.len(), 1);
            assert_eq!(handoffs[0].id, original_id);
            assert_eq!(
                (handoffs[0].source_holder, handoffs[0].source_region),
                (source, source_region)
            );
            assert_eq!(
                (
                    handoffs[0].destination_holder,
                    handoffs[0].destination_region
                ),
                (destination, destination_region)
            );
            let check_consumers = |events: &[crate::trace::TraceEvent], pending: u32| {
                let firewall = crate::trace::refinement_firewall::check_refinement_firewall(events);
                assert!(firewall.first_violation.is_none(), "{firewall:?}");
                assert_eq!(firewall.checked_events, events.len());
                let exporter = crate::trace::tla_export::TlaExporter::try_from_trace(events)
                    .expect("actual admitted destination is a valid transfer owner");
                assert!(exporter.validation_error().is_none());
                assert!(
                    exporter
                        .export_behavior("CreatedDestination")
                        .source
                        .contains("Spec ==")
                );
                let marking =
                    crate::obligation::marking::MarkingAnalyzer::new().analyze_trace(events);
                assert!(marking.is_safe(), "{marking}");
                // Marking counts semantic transitions, not every raw
                // scheduler/clock event: Reserve + Handoff + source
                // Complete, then Commit + destination Complete + 2 closes.
                assert_eq!(marking.events_processed, if pending == 1 { 3 } else { 7 });
                assert_eq!(marking.stats.total_reserved, 1);
                assert_eq!(marking.stats.total_committed, 1 - pending);
                assert_eq!(marking.stats.total_aborted, 0);
                assert_eq!(marking.stats.total_leaked, 0);
                let final_marking = marking.timeline.final_marking().unwrap();
                assert_eq!(final_marking.total_pending(), pending);
                assert_eq!(
                    final_marking.get(ObligationKind::Lease, destination_region),
                    pending
                );
            };
            check_consumers(&prefix, 1);
            assert_eq!(spawns(&prefix, destination), destination_spawn);
            assert_eq!(spawns(&prefix, source), source_spawn);

            // Only after all pre-poll prefix checks, publish the actual
            // executable lane and deliver the held arbitrary observers.
            runtime.scheduler.lock().schedule(destination, 0);
            if let Some(effects) = observer.take() {
                effects.dispatch();
            }
            assert_eq!(destination_polls.load(Ordering::SeqCst), 0);
            let dispatched = runtime.state.trace_handle().snapshot();
            assert_eq!(spawns(&dispatched, destination), destination_spawn);
            assert_eq!(spawns(&dispatched, source), source_spawn);
            check_consumers(&dispatched, 1);
            let report = runtime.run_until_quiescent_with_report();
            assert_eq!(destination_join.try_join().unwrap(), Some(73));
            assert_eq!(destination_polls.load(Ordering::SeqCst), 1);
            assert!(report.lab_test_passed(), "{report:?}");
            assert!(report.refinement_firewall_rule_id.is_none());
            assert!(!report.refinement_firewall_skipped_due_to_trace_truncation);
            let record = runtime.state.obligation(original_id).unwrap();
            assert_eq!(record.state, crate::record::ObligationState::Committed);
            assert_eq!(
                (record.id, record.holder, record.region, record.reserved_at),
                (original_id, destination, destination_region, reserved_at)
            );
            assert_eq!(runtime.state.obligations.iter().count(), 1);
            assert_eq!(runtime.state.tasks_iter().count(), 0);
            assert_eq!(runtime.state.pending_obligation_count(), 0);
            assert_eq!(runtime.state.leak_count(), 0);
            let mailbox = mailbox_of(&runtime);
            assert_eq!(
                mailbox.stats(),
                ObligationMailboxStats {
                    posted: 3,
                    applied: 3,
                    reserved: 1,
                    committed: 1,
                    ..Default::default()
                }
            );
            assert_eq!(mailbox.open_tickets(), 0);
            assert!(mailbox.is_empty());
            for region in [source_region, root] {
                let record = runtime.state.region(region).unwrap();
                assert_eq!(record.pending_obligations(), 0);
                assert_eq!(record.unapplied_obligation_count(), 0);
                runtime.state.close_region_command(
                    region,
                    &crate::types::CancelReason::user("created destination done"),
                );
                assert!(runtime.state.region(region).is_none());
            }
            let closed_report = runtime.run_until_quiescent_with_report();
            assert!(closed_report.lab_test_passed(), "{closed_report:?}");
            assert!(!closed_report.refinement_firewall_skipped_due_to_trace_truncation);
            let terminal = runtime.state.trace_handle().snapshot();
            check_consumers(&terminal, 0);
            assert_eq!(spawns(&terminal, destination), destination_spawn);
            assert_eq!(spawns(&terminal, source), source_spawn);
            let commits: Vec<_> = terminal
                .iter()
                .filter_map(|event| {
                    if event.kind == TraceEventKind::ObligationCommit {
                        if let crate::trace::TraceData::Obligation {
                            obligation,
                            task,
                            region,
                            kind,
                            ..
                        } = event.data
                        {
                            return Some((obligation, task, region, kind));
                        }
                    }
                    None
                })
                .collect();
            assert_eq!(
                commits,
                vec![(
                    original_id,
                    destination,
                    destination_region,
                    ObligationKind::Lease
                )]
            );
            eprintln!(
                "bead=asupersync-bi2462.28 scenario=created_destination_transfer deferred={deferred} cross_region={cross_region} source={source:?} destination={destination:?} id={original_id:?} pre_poll_count=0 final_poll_count=1 stats={:?} report={} closed_report={}",
                mailbox.stats(),
                report.to_json(),
                closed_report.to_json()
            );
        }
    }
}

#[test]
fn checked_transfer_settlement_fence_refuses_without_consuming_pending_token() {
    let (mut runtime, region, source, cx) = checked_holder(1);
    let (_target, destination) = transfer_holder(&mut runtime, region);
    let token = cx
        .try_register_obligation_checked(ObligationKind::Lease, source)
        .unwrap()
        .unwrap();
    let credit = Arc::clone(token.admission.as_ref().unwrap());
    // Pin the actual admission fence before a terminal decision, the
    // pause between direct settlement starting and its arena projection.
    credit.fence_transfers();
    let (reason, token) = token.try_transfer(&destination).unwrap_err().into_parts();
    assert_eq!(reason, ObligationTransferError::SourceSettlementStarted);
    assert!(matches!(
        *credit.resolution.lock().unwrap(),
        AdmissionDecision::Pending
    ));
    assert_eq!(
        runtime.state.region(region).unwrap().pending_obligations(),
        1
    );
    assert_eq!(
        runtime
            .state
            .region(region)
            .unwrap()
            .unapplied_obligation_count(),
        1
    );
    assert!(
        token.abort(ObligationAbortReason::Explicit),
        "returned token can win the terminal race"
    );
    assert_eq!(runtime.state.drain_obligation_posts(64), 2);
    assert_eq!(mailbox_of(&runtime).stats().aborted, 1);
    assert_eq!(mailbox_of(&runtime).stats().refused, 0);
    assert_eq!(runtime.state.pending_obligation_count(), 0);
}

#[test]
fn checked_transfer_long_lineage_settlement_and_retirement_use_bounded_stack() {
    let (mut runtime, region, source, cx) = checked_holder(1);
    let (_target, destination) = transfer_holder(&mut runtime, region);
    let mut token = cx
        .try_register_obligation_checked(ObligationKind::Lease, source)
        .unwrap()
        .unwrap();
    let oldest = Arc::clone(token.admission.as_ref().unwrap());
    assert_eq!(runtime.state.drain_obligation_posts(1), 1);
    let id = runtime
        .state
        .obligations
        .sorted_pending_ids_for_holder(source)[0];
    for index in 0..2048 {
        token = token
            .try_transfer(if index % 2 == 0 { &destination } else { &cx })
            .unwrap();
    }
    let youngest = Arc::downgrade(token.admission.as_ref().unwrap());
    let oldest_weak = Arc::downgrade(&oldest);
    assert_eq!(
        runtime.state.region(region).unwrap().pending_obligations(),
        1
    );
    runtime.state.commit_obligation(id).unwrap();
    assert!(!token.commit());
    assert_eq!(
        runtime.state.drain_obligation_posts_before_completion(None),
        2048
    );
    assert_eq!(
        runtime
            .state
            .region(region)
            .unwrap()
            .unapplied_obligation_count(),
        0
    );
    assert_eq!(mailbox_of(&runtime).open_tickets(), 0);
    assert_eq!(mailbox_of(&runtime).stats().refused, 0);
    drop(runtime);
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
    let worker = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(move || {
            // Retaining the historical root makes all successors uniquely
            // owned by that chain after projection; this drop must iterate.
            drop(oldest);
            done_tx.send(()).unwrap();
        })
        .unwrap();
    done_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("long handoff chain settles and drops on a small stack");
    worker.join().unwrap();
    assert!(oldest_weak.upgrade().is_none());
    assert!(
        youngest.upgrade().is_none(),
        "iterative retirement releases the entire chain"
    );
}

#[test]
fn checked_transfer_shared_lineage_retires_under_concurrent_small_stack_drops() {
    let (mut runtime, region, source, cx) = checked_holder(1);
    let (_target, destination) = transfer_holder(&mut runtime, region);
    let mut token = cx
        .try_register_obligation_checked(ObligationKind::Lease, source)
        .unwrap()
        .unwrap();
    let oldest = Arc::clone(token.admission.as_ref().unwrap());
    let oldest_weak = Arc::downgrade(&oldest);
    assert_eq!(runtime.state.drain_obligation_posts(1), 1);
    let id = runtime
        .state
        .obligations
        .sorted_pending_ids_for_holder(source)[0];
    let mut first_owners = Vec::new();
    let mut second_owners = Vec::new();
    let mut witnesses = Vec::new();
    for index in 0..2048 {
        token = token
            .try_transfer(if index % 2 == 0 { &destination } else { &cx })
            .unwrap();
        let credit = token.admission.as_ref().unwrap();
        first_owners.push(Arc::clone(credit));
        second_owners.push(Arc::clone(credit));
        witnesses.push(Arc::downgrade(credit));
    }
    runtime.state.commit_obligation(id).unwrap();
    assert!(!token.commit());
    assert_eq!(
        runtime.state.drain_obligation_posts_before_completion(None),
        2048
    );
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert_eq!(
        runtime
            .state
            .region(region)
            .unwrap()
            .unapplied_obligation_count(),
        0
    );
    assert_eq!(mailbox_of(&runtime).open_tickets(), 0);
    assert_eq!(mailbox_of(&runtime).stats().refused, 0);
    drop(runtime);
    // Retiring the root reaches a successor that still has external
    // owners. Later concurrent final releases must neither recurse down
    // the remaining lineage nor strand any of its actual credits.
    drop(oldest);
    assert!(oldest_weak.upgrade().is_none());
    assert!(witnesses.iter().all(|credit| credit.strong_count() >= 2));
    let start = Arc::new(std::sync::Barrier::new(2));
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel(2);
    let workers: Vec<_> = [first_owners, second_owners]
        .into_iter()
        .map(|owners| {
            let start = Arc::clone(&start);
            let done_tx = done_tx.clone();
            std::thread::Builder::new()
                .stack_size(64 * 1024)
                .spawn(move || {
                    start.wait();
                    for credit in owners {
                        drop(credit);
                        std::thread::yield_now();
                    }
                    done_tx.send(()).unwrap();
                })
                .unwrap()
        })
        .collect();
    drop(done_tx);
    for _ in 0..workers.len() {
        done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("concurrent shared handoff retirement finishes on small stacks");
    }
    for worker in workers {
        worker.join().unwrap();
    }
    assert!(
        witnesses.iter().all(|credit| credit.upgrade().is_none()),
        "every shared credit retires after its final concurrent release"
    );
}

#[test]
fn checked_transfer_public_id_settlement_stops_concurrent_successor_admission() {
    let (mut runtime, region, source, cx) = checked_holder(1);
    let (_target, destination) = transfer_holder(&mut runtime, region);
    let token = cx
        .try_register_obligation_checked(ObligationKind::Lease, source)
        .unwrap()
        .unwrap();
    assert_eq!(runtime.state.drain_obligation_posts(1), 1);
    let id = runtime
        .state
        .obligations
        .sorted_pending_ids_for_holder(source)[0];
    let accepted = Arc::new(AtomicUsize::new(0));
    let produced = Arc::clone(&accepted);
    let (refused_tx, refused_rx) = std::sync::mpsc::sync_channel(1);
    let producer = std::thread::spawn(move || {
        let mut token = token;
        let started = std::time::Instant::now();
        loop {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(10),
                "settlement must fence the live transfer producer"
            );
            let destination = if token.holder() == source {
                &destination
            } else {
                &cx
            };
            match token.try_transfer(destination) {
                Ok(next) => {
                    token = next;
                    produced.fetch_add(1, Ordering::Release);
                }
                Err(failure) => {
                    let (reason, token) = failure.into_parts();
                    assert!(matches!(
                        reason,
                        ObligationTransferError::SourceSettlementStarted
                            | ObligationTransferError::SourceResolved
                    ));
                    refused_tx.send((reason, token)).unwrap();
                    return;
                }
            }
            std::thread::yield_now();
        }
    });
    let started = std::time::Instant::now();
    while accepted.load(Ordering::Acquire) < 64 {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "producer must make real handoffs before settlement begins"
        );
        std::thread::yield_now();
    }
    let (settled_tx, settled_rx) = std::sync::mpsc::sync_channel(1);
    let settler = std::thread::spawn(move || {
        runtime.state.commit_obligation(id).unwrap();
        runtime.state.drain_obligation_posts_before_completion(None);
        assert_eq!(
            runtime.state.obligation(id).unwrap().state,
            crate::record::ObligationState::Committed
        );
        assert_eq!(
            runtime.state.region(region).unwrap().pending_obligations(),
            0
        );
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            0
        );
        assert_eq!(mailbox_of(&runtime).stats().refused, 0);
        assert_eq!(mailbox_of(&runtime).open_tickets(), 0);
        settled_tx.send(runtime).unwrap();
    });
    let runtime = settled_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("public-ID settlement completes while transfers compete");
    let (reason, token) = refused_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("competing admission observes the shared lineage fence");
    assert!(!token.commit());
    producer.join().unwrap();
    settler.join().unwrap();
    assert!(accepted.load(Ordering::Acquire) >= 64);
    assert_eq!(
        mailbox_of(&runtime).stats().posted,
        mailbox_of(&runtime).stats().applied
    );
    eprintln!(
        "public-ID settlement id={id:?} concurrent_handoffs={} producer_refusal={reason:?} final_state=Committed",
        accepted.load(Ordering::Acquire)
    );
}

#[test]
fn checked_external_dispatch_admits_drains_and_retires_its_actual_holder() {
    use crate::runtime::scheduler::three_lane::ThreeLaneScheduler;
    use crate::runtime::state::{AdmissionRegionTarget, AdmissionTaskTarget};
    use crate::sync::ContendedMutex;
    use crate::trace::distributed::{LogicalClockMode, LogicalTime};

    for limit in [0, 1] {
        let state = Arc::new(ContendedMutex::new(
            "checked_external_state",
            RuntimeState::new(),
        ));
        // This is the external-only dispatch shape: no ShardedState is
        // installed, and the embedded task table stays empty throughout.
        let tasks = Arc::new(ContendedMutex::new(
            "checked_external_tasks",
            crate::runtime::TaskTable::new(),
        ));
        let mailbox = Arc::new(ObligationMailbox::new());
        let liveness = Arc::new(());
        let polls = Arc::new(AtomicUsize::new(0));
        let observed_polls = Arc::clone(&polls);
        let (region, holder, mut handle, spawn_effects) = {
            let mut runtime = state.lock().unwrap();
            runtime.set_logical_clock_mode(LogicalClockMode::Lamport);
            runtime.set_obligation_leak_response(ObligationLeakResponse::Log);
            runtime.set_obligation_gateway(Arc::new(ObligationGateway::new(
                Arc::clone(&mailbox),
                Arc::new(|| {}),
                Arc::downgrade(&liveness),
            )));
            let region = runtime.create_root_region(Budget::INFINITE);
            assert!(runtime.set_region_limits(
                region,
                crate::record::region::RegionLimits {
                    max_obligations: Some(limit),
                    ..crate::record::region::RegionLimits::UNLIMITED
                }
            ));
            let mut held = None;
            let future = std::future::poll_fn(move |context| {
                let cx = Cx::current().expect("native worker installs the external holder Cx");
                assert_eq!(cx.region_id(), region);
                if observed_polls.fetch_add(1, Ordering::SeqCst) == 0 {
                    for _ in 0..17 {
                        let _ = cx.logical_tick();
                    }
                    if limit == 1 {
                        let token = cx
                            .try_register_obligation_checked(
                                ObligationKind::SendPermit,
                                cx.task_id(),
                            )
                            .unwrap()
                            .expect("external holder has authoritative admission");
                        assert_eq!(token.holder(), cx.task_id());
                        assert_eq!(token.region(), region);
                        held = Some(token);
                    }
                    assert!(matches!(cx.try_register_obligation_checked(
                            ObligationKind::SendPermit, cx.task_id(),
                        ), Err(ObligationAdmissionError::LimitReached { limit: quota, live })
                            if quota == limit && live == limit));
                    context.waker().wake_by_ref();
                    return std::task::Poll::Pending;
                }
                if let Some(token) = held.take() {
                    assert!(token.commit());
                    // The first Commit is still queued. The same external
                    // holder must nevertheless be able to reuse its quota.
                    let next = cx
                        .try_register_obligation_checked(ObligationKind::Lease, cx.task_id())
                        .unwrap()
                        .expect("same-poll external quota reuse");
                    assert!(next.abort(ObligationAbortReason::Explicit));
                }
                std::task::Poll::Ready(83_u32)
            });
            let mut target = AdmissionTaskTarget::External(tasks.lock().unwrap());
            let (holder, handle, spawn_effects) = runtime
                .create_task_with_deferred_spawn_effects_in(
                    region,
                    Budget::INFINITE,
                    future,
                    &mut target,
                    &AdmissionRegionTarget::Embedded,
                )
                .expect("mint a real holder directly into the dispatch table");
            assert!(runtime.tasks.is_empty());
            assert_eq!(runtime.tasks.stored_future_count(), 0);
            (region, holder, handle, spawn_effects)
        };
        let cx = tasks
            .lock()
            .unwrap()
            .task(holder)
            .unwrap()
            .cx
            .clone()
            .unwrap();
        let mut scheduler = ThreeLaneScheduler::new_with_options_and_task_table(
            1,
            &state,
            Some(Arc::clone(&tasks)),
            16,
            false,
            32,
        );
        let mut worker = scheduler.take_workers().remove(0);
        scheduler.inject_ready(holder, 0);
        spawn_effects.dispatch();
        let worker_state = Arc::clone(&state);
        let worker_tasks = Arc::clone(&tasks);
        let worker_mailbox = Arc::clone(&mailbox);
        let (completed_tx, completed_rx) = std::sync::mpsc::sync_channel(1);
        let worker_thread = std::thread::spawn(move || {
            assert_eq!(worker.next_task(), Some(holder));
            worker.execute(holder);
            assert_eq!(worker_mailbox.stats().posted, limit as u64);
            assert_eq!(worker_mailbox.stats().applied, 0);
            assert_eq!(worker_mailbox.open_tickets(), 0);
            {
                let runtime = worker_state.lock().unwrap();
                assert!(runtime.tasks.is_empty());
                assert!(worker_tasks.lock().unwrap().task(holder).is_some());
                assert_eq!(runtime.region(region).unwrap().pending_obligations(), limit);
            }
            // The ordinary native selection path must drain against the
            // selected external table while the holder is still live.
            assert_eq!(worker.next_task(), Some(holder));
            assert_eq!(worker_mailbox.stats().reserved, limit as u64);
            assert_eq!(worker_mailbox.stats().applied, limit as u64);
            assert_eq!(worker_mailbox.stats().refused, 0);
            assert_eq!(worker_mailbox.open_tickets(), limit);
            {
                let runtime = worker_state.lock().unwrap();
                assert!(runtime.tasks.is_empty());
                assert!(worker_tasks.lock().unwrap().task(holder).is_some());
                assert_eq!(runtime.pending_obligation_count(), limit);
                for (_, record) in runtime.obligations.iter() {
                    assert_eq!(record.holder, holder);
                    assert_eq!(record.region, region);
                }
            }
            worker.execute(holder);
            drop(worker);
            completed_tx
                .send(())
                .expect("completion receiver remains alive");
        });
        // A dispatch or lock regression must fail within a bounded wait.
        // The owned JoinHandle detaches on timeout; no scoped join can
        // block this test's unwind waiting for the stuck worker.
        completed_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap_or_else(|error| {
                panic!("external native worker completion limit={limit}: {error}");
            });
        worker_thread
            .join()
            .expect("external native worker completes without panic");
        assert_eq!(polls.load(Ordering::SeqCst), 2);
        assert_eq!(handle.try_join().unwrap(), Some(83));
        assert!(matches!(
            cx.try_register_obligation_checked(ObligationKind::SendPermit, holder,),
            Err(ObligationAdmissionError::HolderNotLive)
        ));
        let runtime = state.lock().unwrap();
        assert!(runtime.tasks.is_empty());
        assert_eq!(runtime.tasks.stored_future_count(), 0);
        assert!(tasks.lock().unwrap().is_empty());
        assert_eq!(tasks.lock().unwrap().stored_future_count(), 0);
        assert_eq!(runtime.pending_obligation_count(), 0);
        assert_eq!(runtime.leak_count(), 0);
        let record = runtime.region(region).unwrap();
        assert_eq!(record.pending_obligations(), 0);
        assert_eq!(record.pending_obligation_post_count(), 0);
        assert_eq!(record.unapplied_obligation_count(), 0);
        assert!(matches!(
            record.close_outcome(),
            Some(crate::types::Outcome::Ok(()))
        ));
        let stats = mailbox.stats();
        assert_eq!(stats.posted, 4 * limit as u64);
        assert_eq!(stats.applied, stats.posted);
        assert_eq!(stats.reserved, 2 * limit as u64);
        assert_eq!(stats.committed, limit as u64);
        assert_eq!(stats.aborted, limit as u64);
        assert_eq!(stats.refused, 0);
        assert_eq!(stats.leaked, 0);
        assert!(mailbox.is_empty());
        assert_eq!(mailbox.open_tickets(), 0);
        let mut previous_tick = 17;
        let mut traced = 0;
        for event in runtime.trace_handle().snapshot() {
            if matches!(
                event.kind,
                TraceEventKind::ObligationReserve
                    | TraceEventKind::ObligationCommit
                    | TraceEventKind::ObligationAbort
            ) {
                let Some(LogicalTime::Lamport(tick)) = event.logical_time else {
                    panic!("external holder attribution missing: {event:?}");
                };
                assert!(tick.raw() > previous_tick, "{event:?}");
                previous_tick = tick.raw();
                traced += 1;
            }
        }
        assert_eq!(traced, 4 * limit);
        eprintln!(
            "checked external-only dispatch limit={limit} holder={holder:?} region={region:?} polls=2 result=83 trace_events={traced} stats={stats:?}"
        );
    }
}

#[test]
fn checked_admission_shares_zero_one_n_quota_before_any_drain() {
    for limit in [0, 1, 4] {
        let (mut runtime, region, holder, cx) = checked_holder(limit);
        let mailbox = mailbox_of(&runtime);
        let mut tokens = Vec::new();
        for live in 0..limit {
            tokens.push(
                cx.try_register_obligation_checked(ObligationKind::SendPermit, holder)
                    .expect("quota available")
                    .expect("runtime tracked"),
            );
            assert_eq!(
                runtime.state.region(region).unwrap().pending_obligations(),
                live + 1
            );
        }
        assert!(
            matches!(cx.try_register_obligation_checked(ObligationKind::SendPermit, holder),
                Err(ObligationAdmissionError::LimitReached { limit: observed_limit, live })
                    if observed_limit == limit && live == limit)
        );
        assert!(
            runtime
                .state
                .create_obligation(ObligationKind::SendPermit, holder, region, None)
                .is_err()
        );
        assert_eq!(mailbox.len(), limit);
        assert_eq!(
            runtime.state.pending_obligation_count(),
            0,
            "arena projection has not run"
        );
        for token in tokens {
            assert!(token.commit());
        }
        assert_eq!(
            runtime.state.region(region).unwrap().pending_obligations(),
            0
        );
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            limit
        );
        assert_eq!(runtime.state.drain_obligation_posts(64), limit * 2);
        assert_eq!(runtime.state.pending_obligation_count(), 0);
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            0
        );
        assert_eq!(mailbox.stats().reserved, limit as u64);
        assert_eq!(mailbox.stats().committed, limit as u64);
        assert_eq!(mailbox.stats().refused, 0);
        assert_eq!(mailbox.open_tickets(), 0);
        eprintln!(
            "checked quota limit={limit} region={region:?} holder={holder:?} stats={:?}",
            mailbox.stats()
        );
    }
}

#[test]
fn checked_same_poll_settlement_and_direct_admission_conserve_one_credit() {
    let (mut runtime, region, holder, cx) = checked_holder(1);
    let mailbox = mailbox_of(&runtime);
    let direct = runtime
        .state
        .create_obligation(ObligationKind::Lease, holder, region, None)
        .unwrap();
    assert!(matches!(
        cx.try_register_obligation_checked(ObligationKind::SendPermit, holder),
        Err(ObligationAdmissionError::LimitReached { limit: 1, live: 1 })
    ));
    runtime.state.commit_obligation(direct).unwrap();
    for _ in 0..65 {
        let token = cx
            .try_register_obligation_checked(ObligationKind::SendPermit, holder)
            .unwrap()
            .unwrap();
        assert_eq!(
            runtime.state.region(region).unwrap().pending_obligations(),
            1
        );
        assert!(token.commit());
        assert_eq!(
            runtime.state.region(region).unwrap().pending_obligations(),
            0
        );
    }
    // All 130 posts remain unapplied, but their live quota is already free.
    assert_eq!(mailbox.len(), 130);
    let direct = runtime
        .state
        .create_obligation(ObligationKind::Lease, holder, region, None)
        .unwrap();
    assert_eq!(
        runtime.state.drain_obligation_posts_before_completion(None),
        130
    );
    assert_eq!(
        runtime.state.region(region).unwrap().pending_obligations(),
        1
    );
    assert_eq!(runtime.state.pending_obligation_count(), 1);
    runtime
        .state
        .abort_obligation(direct, ObligationAbortReason::Explicit)
        .unwrap();
    assert_eq!(
        runtime.state.region(region).unwrap().pending_obligations(),
        0
    );
    assert_eq!(
        runtime.state.region(region).unwrap().double_resolve_count(),
        0
    );
    assert_eq!(mailbox.stats().committed, 65);
    assert_eq!(mailbox.stats().refused, 0);
    assert_eq!(mailbox.open_tickets(), 0);
}

#[test]
fn checked_publication_precedes_revoke_and_old_credit_still_resolves() {
    let (mut runtime, region, holder, cx) = checked_holder(1);
    let mailbox = mailbox_of(&runtime);
    let entered = Arc::new(std::sync::Barrier::new(2));
    let resume = Arc::new(std::sync::Barrier::new(2));
    let liveness = Arc::new(());
    let notifications = Arc::new(AtomicUsize::new(0));
    let notify = {
        let entered = Arc::clone(&entered);
        let resume = Arc::clone(&resume);
        let notifications = Arc::clone(&notifications);
        Arc::new(move || {
            if notifications.fetch_add(1, Ordering::SeqCst) == 0 {
                entered.wait();
                resume.wait();
            }
        })
    };
    let gateway = Arc::new(ObligationGateway::new(
        Arc::clone(&mailbox),
        notify,
        Arc::downgrade(&liveness),
    ));
    let producer = cx
        .clone()
        .with_obligation_gateway(Some(Arc::clone(&gateway)), None);
    let thread = std::thread::spawn(move || {
        producer.try_register_obligation_checked(ObligationKind::SendPermit, holder)
    });
    entered.wait();
    assert_eq!(
        mailbox.len(),
        1,
        "Reserve is published before arbitrary notification"
    );
    runtime
        .state
        .revoke_obligation_admission_before_completion(holder, None);
    assert!(matches!(
        cx.try_register_obligation_checked(ObligationKind::SendPermit, holder),
        Err(ObligationAdmissionError::HolderNotLive)
    ));
    assert!(
        runtime
            .state
            .create_obligation(ObligationKind::Lease, holder, region, None)
            .is_err()
    );
    assert_eq!(
        runtime.state.drain_obligation_posts_before_completion(None),
        1
    );
    assert_eq!(
        runtime.state.pending_obligation_count(),
        1,
        "accepted credit survives revocation"
    );
    resume.wait();
    let token = thread.join().unwrap().unwrap().unwrap();
    assert!(token.abort(ObligationAbortReason::Explicit));
    assert_eq!(
        runtime.state.region(region).unwrap().pending_obligations(),
        0
    );
    assert_eq!(runtime.state.drain_obligation_posts(64), 1);
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert_eq!(mailbox.stats().refused, 0);
    assert_eq!(mailbox.open_tickets(), 0);
}

#[test]
fn unchecked_notify_panic_aborts_reservation_before_or_after_application() {
    for apply_before_panic in [false, true] {
        let (runtime, region, holder, cx) = checked_holder(1);
        let mailbox = mailbox_of(&runtime);
        let pending = runtime
            .state
            .region(region)
            .unwrap()
            .pending_obligation_post_handle();
        let runtime = Arc::new(Mutex::new(runtime));
        let liveness = Arc::new(());
        let notifications = Arc::new(AtomicUsize::new(0));
        let notify = {
            let runtime = Arc::clone(&runtime);
            let mailbox = Arc::clone(&mailbox);
            let notifications = Arc::clone(&notifications);
            Arc::new(move || {
                notifications.fetch_add(1, Ordering::SeqCst);
                assert_eq!(mailbox.len(), 1, "Reserve precedes notification");
                if apply_before_panic {
                    let mut runtime = runtime.lock().unwrap();
                    assert_eq!(runtime.state.drain_obligation_posts(64), 1);
                    assert_eq!(runtime.state.pending_obligation_count(), 1);
                }
                panic!("original unchecked admission notification panic");
            })
        };
        let gateway = Arc::new(ObligationGateway::new(
            Arc::clone(&mailbox),
            notify,
            Arc::downgrade(&liveness),
        ));
        let cx = cx.with_obligation_gateway(Some(gateway), Some(pending));
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _token = cx.try_register_obligation(ObligationKind::SendPermit, holder);
        }))
        .expect_err("notifier panic must propagate");
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"original unchecked admission notification panic")
        );
        assert_eq!(notifications.load(Ordering::SeqCst), 1);
        let mut runtime = runtime.lock().unwrap();
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .pending_obligation_post_count(),
            0
        );
        assert_eq!(
            runtime.state.drain_obligation_posts(64),
            if apply_before_panic { 1 } else { 2 }
        );
        let stats = mailbox.stats();
        assert_eq!(stats.posted, 2);
        assert_eq!(stats.applied, 2);
        assert_eq!(stats.reserved, 1);
        assert_eq!(stats.aborted, 1);
        assert_eq!(stats.leaked, 0);
        assert_eq!(stats.refused, 0);
        assert_eq!(runtime.state.pending_obligation_count(), 0);
        assert_eq!(runtime.state.leak_count(), 0);
        assert_eq!(mailbox.open_tickets(), 0);
    }
}

#[test]
fn unchecked_returned_token_still_reports_a_leak_during_unwind() {
    let (mut runtime, region, holder, cx) = checked_holder(1);
    let mailbox = mailbox_of(&runtime);
    let pending = runtime
        .state
        .region(region)
        .unwrap()
        .pending_obligation_post_handle();
    let liveness = Arc::new(());
    let notifications = Arc::new(AtomicUsize::new(0));
    let notify = {
        let notifications = Arc::clone(&notifications);
        Arc::new(move || {
            notifications.fetch_add(1, Ordering::SeqCst);
        })
    };
    let gateway = Arc::new(ObligationGateway::new(
        Arc::clone(&mailbox),
        notify,
        Arc::downgrade(&liveness),
    ));
    let cx = cx.with_obligation_gateway(Some(gateway), Some(pending));
    let token = cx
        .try_register_obligation(ObligationKind::SendPermit, holder)
        .unwrap();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _token = token;
        panic!("original token owner panic");
    }))
    .expect_err("owner panic must propagate");
    assert_eq!(
        panic.downcast_ref::<&str>(),
        Some(&"original token owner panic")
    );
    assert_eq!(notifications.load(Ordering::SeqCst), 2);
    assert_eq!(runtime.state.drain_obligation_posts(64), 2);
    assert_eq!(mailbox.stats().reserved, 1);
    assert_eq!(mailbox.stats().leaked, 1);
    assert_eq!(mailbox.stats().aborted, 0);
    assert_eq!(mailbox.stats().refused, 0);
    assert_eq!(runtime.state.leak_count(), 1);
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert_eq!(
        runtime
            .state
            .region(region)
            .unwrap()
            .pending_obligation_post_count(),
        0
    );
    assert_eq!(mailbox.open_tickets(), 0);
}

#[test]
fn returned_tokens_wake_the_runtime_during_external_unwind() {
    struct ResolveOnDrop {
        token: Option<ObligationToken>,
        abort: bool,
    }

    impl Drop for ResolveOnDrop {
        fn drop(&mut self) {
            if let Some(token) = self.token.take() {
                if self.abort {
                    assert!(token.abort(ObligationAbortReason::Cancel));
                } else {
                    drop(token);
                }
            }
        }
    }

    for checked in [false, true] {
        for abort in [false, true] {
            let (mut runtime, region, holder, cx) = checked_holder(1);
            let mailbox = mailbox_of(&runtime);
            let pending = runtime
                .state
                .region(region)
                .unwrap()
                .pending_obligation_post_handle();
            let liveness = Arc::new(());
            let notifications = Arc::new(AtomicUsize::new(0));
            let (wake_tx, wake_rx) = std::sync::mpsc::channel();
            let notify = {
                let notifications = Arc::clone(&notifications);
                Arc::new(move || {
                    notifications.fetch_add(1, Ordering::SeqCst);
                    wake_tx.send(()).unwrap();
                    assert!(
                        !std::thread::panicking(),
                        "secondary external cleanup notification panic"
                    );
                })
            };
            let gateway = Arc::new(ObligationGateway::new(
                Arc::clone(&mailbox),
                notify,
                Arc::downgrade(&liveness),
            ));
            let cx = cx.with_obligation_gateway(Some(gateway), Some(pending));
            let token = if checked {
                cx.try_register_obligation_checked(ObligationKind::SendPermit, holder)
                    .unwrap()
                    .unwrap()
            } else {
                cx.try_register_obligation(ObligationKind::SendPermit, holder)
                    .unwrap()
            };
            wake_rx.try_recv().expect("reservation wakes the runtime");
            assert_eq!(runtime.state.drain_obligation_posts(64), 1);
            let producer = std::thread::spawn(move || {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _cleanup = ResolveOnDrop {
                        token: Some(token),
                        abort,
                    };
                    panic!("original external token owner panic");
                }))
            });
            // Wait for an actual notification, rather than polling a mailbox
            // that could conceal a lost wake on an otherwise parked runtime.
            wake_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("terminal cleanup must wake the waiting runtime");
            let panic = producer
                .join()
                .expect("external thread catches its original panic")
                .expect_err("the original owner panic must propagate");
            assert_eq!(
                panic.downcast_ref::<&str>(),
                Some(&"original external token owner panic")
            );
            assert_eq!(notifications.load(Ordering::SeqCst), 2);
            assert_eq!(runtime.state.drain_obligation_posts(64), 1);
            let stats = mailbox.stats();
            assert_eq!(stats.reserved, 1);
            assert_eq!(stats.aborted, u64::from(abort));
            assert_eq!(stats.leaked, u64::from(!abort));
            assert_eq!(stats.refused, 0);
            assert_eq!(runtime.state.pending_obligation_count(), 0);
            assert_eq!(
                runtime
                    .state
                    .region(region)
                    .unwrap()
                    .pending_obligation_post_count(),
                0
            );
            assert_eq!(mailbox.open_tickets(), 0);
        }
    }
}

#[test]
fn unchecked_permit_cleanup_conserves_obligations_across_panic_boundaries() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    fn release<T>(permit: T, owner_panics: bool) {
        if owner_panics {
            let _permit = permit;
            panic!("original permit owner panic");
        }
        drop(permit);
    }

    for primitive in ["mpsc", "oneshot", "broadcast", "semaphore"] {
        for phase in ["admission_panic", "owner_panic", "drop", "settlement_panic"] {
            let (mut runtime, region, _, cx) = checked_holder(1);
            let mailbox = mailbox_of(&runtime);
            let pending = runtime
                .state
                .region(region)
                .unwrap()
                .pending_obligation_post_handle();
            let liveness = Arc::new(());
            let notifications = Arc::new(AtomicUsize::new(0));
            let unwind_notifications = Arc::new(AtomicUsize::new(0));
            let notify = {
                let notifications = Arc::clone(&notifications);
                let unwind_notifications = Arc::clone(&unwind_notifications);
                Arc::new(move || {
                    let call = notifications.fetch_add(1, Ordering::SeqCst);
                    if std::thread::panicking() {
                        unwind_notifications.fetch_add(1, Ordering::SeqCst);
                        panic!("secondary permit notification panic");
                    } else if (phase == "admission_panic" && call == 0)
                        || (phase == "settlement_panic" && call == 1)
                    {
                        panic!("original permit notification panic");
                    }
                })
            };
            let gateway = Arc::new(ObligationGateway::new(
                Arc::clone(&mailbox),
                notify,
                Arc::downgrade(&liveness),
            ));
            let cx = cx.with_obligation_gateway(Some(gateway), Some(pending));
            let (mpsc_tx, mut mpsc_rx) = crate::channel::mpsc::channel::<u8>(1);
            let (oneshot_tx, mut oneshot_rx) = crate::channel::oneshot::channel::<u8>();
            let (broadcast_tx, mut broadcast_rx) = crate::channel::broadcast::channel::<u8>(1);
            let semaphore = crate::sync::Semaphore::new(1);
            let mut context = Context::from_waker(Waker::noop());
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let owner_panics = phase == "owner_panic";
                match primitive {
                    "mpsc" => {
                        let mut reserve = Box::pin(mpsc_tx.reserve(&cx));
                        let Poll::Ready(Ok(permit)) = reserve.as_mut().poll(&mut context) else {
                            panic!("available channel must grant its permit");
                        };
                        release(permit, owner_panics);
                    }
                    "oneshot" => release(oneshot_tx.reserve(&cx).unwrap(), owner_panics),
                    "broadcast" => release(broadcast_tx.reserve(&cx).unwrap(), owner_panics),
                    "semaphore" => {
                        let mut acquire = Box::pin(semaphore.acquire(&cx, 1));
                        let Poll::Ready(Ok(permit)) = acquire.as_mut().poll(&mut context) else {
                            panic!("available semaphore must grant its permit");
                        };
                        release(permit, owner_panics);
                    }
                    _ => unreachable!(),
                }
            }));
            if phase == "drop" {
                result.expect("ordinary permit cleanup must succeed");
            } else {
                let panic = result.expect_err("the planted panic must propagate");
                let expected = if phase == "owner_panic" {
                    "original permit owner panic"
                } else {
                    "original permit notification panic"
                };
                assert_eq!(panic.downcast_ref::<&str>(), Some(&expected));
            }
            assert_eq!(
                unwind_notifications.load(Ordering::SeqCst),
                usize::from(phase == "owner_panic")
            );
            assert_eq!(
                notifications.load(Ordering::SeqCst),
                if phase == "admission_panic" {
                    1
                } else {
                    2
                },
                "{primitive} {phase}"
            );
            assert_eq!(
                mpsc_tx.telemetry_snapshot(0).reserved_uncommitted_obligations,
                0
            );
            mpsc_tx.try_send(7).unwrap();
            assert_eq!(mpsc_rx.try_recv(), Ok(7));
            assert_eq!(
                oneshot_rx.try_recv(),
                Err(crate::channel::oneshot::TryRecvError::Closed)
            );
            assert_eq!(
                broadcast_rx.try_recv(),
                Err(crate::channel::broadcast::TryRecvError::Empty)
            );
            assert_eq!(semaphore.available_permits(), 1);
            assert_eq!(runtime.state.drain_obligation_posts(64), 2);
            let committed = u64::from(primitive == "semaphore" && phase != "admission_panic");
            let stats = mailbox.stats();
            assert_eq!(stats.posted, 2);
            assert_eq!(stats.applied, 2);
            assert_eq!(stats.reserved, 1);
            assert_eq!(stats.committed, committed);
            assert_eq!(stats.aborted, 1 - committed);
            assert_eq!(stats.leaked, 0);
            assert_eq!(stats.refused, 0);
            assert_eq!(runtime.state.pending_obligation_count(), 0);
            assert_eq!(runtime.state.leak_count(), 0);
            assert_eq!(
                runtime
                    .state
                    .region(region)
                    .unwrap()
                    .pending_obligation_post_count(),
                0
            );
            assert_eq!(mailbox.open_tickets(), 0);
        }
    }
}

#[test]
fn checked_notify_panic_aborts_unreturned_credit_without_double_panic() {
    let (mut runtime, region, holder, cx) = checked_holder(1);
    let mailbox = mailbox_of(&runtime);
    let liveness = Arc::new(());
    let notifications = Arc::new(AtomicUsize::new(0));
    let notify = {
        let notifications = Arc::clone(&notifications);
        Arc::new(move || {
            notifications.fetch_add(1, Ordering::SeqCst);
            panic!("original checked admission notification panic");
        })
    };
    let gateway = Arc::new(ObligationGateway::new(
        Arc::clone(&mailbox),
        notify,
        Arc::downgrade(&liveness),
    ));
    let cx = cx.with_obligation_gateway(Some(gateway), None);
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _token = cx.try_register_obligation_checked(ObligationKind::SendPermit, holder);
    }))
    .expect_err("notifier panic must propagate");
    assert_eq!(
        panic.downcast_ref::<&str>(),
        Some(&"original checked admission notification panic")
    );
    assert_eq!(
        notifications.load(Ordering::SeqCst),
        1,
        "unwind cleanup must not notify again"
    );
    assert_eq!(
        runtime.state.region(region).unwrap().pending_obligations(),
        0
    );
    assert_eq!(
        runtime
            .state
            .region(region)
            .unwrap()
            .unapplied_obligation_count(),
        1
    );
    assert_eq!(runtime.state.drain_obligation_posts(64), 2);
    assert_eq!(mailbox.stats().reserved, 1);
    assert_eq!(mailbox.stats().aborted, 1);
    assert_eq!(mailbox.stats().leaked, 0);
    assert_eq!(mailbox.stats().refused, 0);
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert_eq!(
        runtime
            .state
            .region(region)
            .unwrap()
            .unapplied_obligation_count(),
        0
    );
    assert_eq!(mailbox.open_tickets(), 0);
}

#[test]
fn checked_completion_and_late_resolve_choose_one_attributed_terminal() {
    for commit_before_audit in [false, true] {
        let (mut runtime, region, holder, cx) = checked_holder(1);
        let mailbox = mailbox_of(&runtime);
        let token = cx
            .try_register_obligation_checked(ObligationKind::SendPermit, holder)
            .unwrap()
            .unwrap();
        let ticket = token.ticket();
        assert_eq!(runtime.state.drain_obligation_posts(1), 1);
        let id = *mailbox.tickets.lock().unwrap().get(&ticket).unwrap();
        let mut retained = Some(token);
        runtime
            .state
            .revoke_obligation_admission_before_completion(holder, None);
        if commit_before_audit {
            assert!(retained.take().unwrap().commit());
        }
        let _ = runtime.state.update_task(holder, |record| {
            assert!(record.complete(crate::types::Outcome::Ok(())));
        });
        let _effects = runtime.state.task_completed(holder);
        let record = runtime.state.obligation(id).unwrap();
        assert_eq!(record.holder, holder);
        assert_eq!(record.region, region);
        assert_eq!(
            record.state,
            if commit_before_audit {
                crate::record::ObligationState::Committed
            } else {
                crate::record::ObligationState::Leaked
            }
        );
        if let Some(token) = retained {
            assert!(
                !token.commit(),
                "completion already terminalized the same credit"
            );
        }
        assert_eq!(
            runtime.state.drain_obligation_posts(64),
            usize::from(commit_before_audit)
        );
        assert_eq!(runtime.state.leak_count(), u64::from(!commit_before_audit));
        assert_eq!(
            runtime.state.region(region).unwrap().pending_obligations(),
            0
        );
        assert_eq!(
            runtime
                .state
                .region(region)
                .unwrap()
                .unapplied_obligation_count(),
            0
        );
        assert_eq!(mailbox.open_tickets(), 0);
        assert_eq!(mailbox.stats().refused, 0);
    }
}

#[test]
fn checked_removed_generation_and_missing_runtime_cannot_fall_back_untracked() {
    let (mut runtime, region, holder, cx) = checked_holder(1);
    let stateless = Cx::for_testing();
    assert!(
        stateless
            .try_register_obligation_checked(ObligationKind::SendPermit, stateless.task_id())
            .unwrap()
            .is_none()
    );
    let unbound = cx.clone().with_obligation_gateway(None, None);
    assert!(matches!(
        unbound.try_register_obligation_checked(ObligationKind::SendPermit, holder),
        Err(ObligationAdmissionError::RuntimeUnavailable)
    ));
    let (other, _handle) = runtime
        .state
        .create_task(region, Budget::INFINITE, std::future::pending::<()>())
        .unwrap();
    assert!(matches!(
        cx.try_register_obligation_checked(ObligationKind::SendPermit, other),
        Err(ObligationAdmissionError::HolderMismatch)
    ));
    let removed = runtime
        .state
        .remove_task(holder)
        .expect("remove original generation");
    assert!(matches!(
        cx.try_register_obligation_checked(ObligationKind::SendPermit, holder),
        Err(ObligationAdmissionError::HolderNotLive)
    ));
    let (replacement, _handle) = runtime
        .state
        .create_task(region, Budget::INFINITE, std::future::pending::<()>())
        .unwrap();
    assert_ne!(replacement, holder);
    let replacement_cx = runtime.state.task(replacement).unwrap().cx.clone().unwrap();
    let token = replacement_cx
        .try_register_obligation_checked(ObligationKind::SendPermit, replacement)
        .unwrap()
        .unwrap();
    assert!(token.commit());
    assert_eq!(runtime.state.drain_obligation_posts(64), 2);
    assert_eq!(mailbox_of(&runtime).stats().refused, 0);
    assert_eq!(
        runtime.state.region(region).unwrap().pending_obligations(),
        0
    );
    drop(removed);
}

#[test]
fn checked_close_waits_for_applied_terminal_after_live_quota_released() {
    let (mut runtime, region, holder, cx) = checked_holder(1);
    let token = cx
        .try_register_obligation_checked(ObligationKind::SendPermit, holder)
        .unwrap()
        .unwrap();
    let credit = Arc::clone(token.admission.as_ref().unwrap());
    assert!(token.commit());
    let record = runtime.state.region(region).unwrap();
    record.remove_task(holder);
    assert!(record.begin_close(None));
    assert!(record.begin_finalize());
    assert_eq!(record.pending_obligations(), 0);
    assert_eq!(record.unapplied_obligation_count(), 1);
    assert!(!record.is_quiescent());
    assert!(!record.ready_to_finalize(&|_| true));
    assert!(!record.complete_close());
    assert!(!runtime.state.can_region_complete_close(region));
    assert!(matches!(
        cx.try_register_obligation_checked(ObligationKind::SendPermit, holder),
        Err(ObligationAdmissionError::RegionClosed)
    ));
    assert_eq!(runtime.state.drain_obligation_posts(64), 2);
    assert_eq!(mailbox_of(&runtime).stats().reserved, 1);
    assert_eq!(mailbox_of(&runtime).stats().committed, 1);
    assert_eq!(mailbox_of(&runtime).stats().refused, 0);
    assert!(credit.application_finished.load(Ordering::Acquire));
    assert_eq!(mailbox_of(&runtime).open_tickets(), 0);
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    // The terminal advance completes close and reclaims the record. A
    // retained Closed record is not this runtime's completed-close shape.
    assert!(runtime.state.region(region).is_none());
    assert_eq!(
        runtime
            .state
            .trace_handle()
            .snapshot()
            .iter()
            .filter(|event| {
                event.kind == TraceEventKind::RegionCloseComplete
                    && matches!(event.data,
                crate::trace::TraceData::Region { region: closed, .. } if closed == region)
            })
            .count(),
        1
    );
}

#[test]
fn checked_runtime_teardown_releases_unmaterialized_credit_once() {
    let (mut runtime, region, holder, cx) = checked_holder(1);
    let mailbox = mailbox_of(&runtime);
    let liveness = Arc::new(());
    let gateway = Arc::new(ObligationGateway::new(
        Arc::clone(&mailbox),
        Arc::new(|| {}),
        Arc::downgrade(&liveness),
    ));
    let cx = cx.with_obligation_gateway(Some(gateway), None);
    let token = cx
        .try_register_obligation_checked(ObligationKind::SendPermit, holder)
        .unwrap()
        .unwrap();
    drop(liveness);
    assert!(!token.commit());
    assert!(matches!(
        cx.try_register_obligation_checked(ObligationKind::SendPermit, holder),
        Err(ObligationAdmissionError::RuntimeUnavailable)
    ));
    assert_eq!(
        runtime.state.region(region).unwrap().pending_obligations(),
        0
    );
    assert_eq!(
        runtime
            .state
            .region(region)
            .unwrap()
            .unapplied_obligation_count(),
        0
    );
    assert_eq!(runtime.state.drain_obligation_posts(64), 1);
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert_eq!(mailbox.open_tickets(), 0);
    assert_eq!(mailbox.stats().refused, 0);
}

#[test]
fn checked_late_resolution_after_actual_lab_drop_retires_existing_ticket() {
    for materialized in [false, true] {
        for terminal in ["commit", "abort", "drop"] {
            let (mut runtime, _region, holder, cx) = checked_holder(1);
            let mailbox = mailbox_of(&runtime);
            let gateway = runtime.state.obligation_gateway().unwrap();
            let token = cx
                .try_register_obligation_checked(ObligationKind::SendPermit, holder)
                .unwrap()
                .expect("real Lab holder returns an accepted token");
            let credit = Arc::clone(token.admission.as_ref().unwrap());
            if materialized {
                assert_eq!(runtime.state.drain_obligation_posts(1), 1);
                assert_eq!(runtime.state.pending_obligation_count(), 1);
                assert_eq!(mailbox.open_tickets(), 1);
            } else {
                assert_eq!(runtime.state.pending_obligation_count(), 0);
                assert_eq!(mailbox.open_tickets(), 0);
            }
            assert!(!credit.application_finished.load(Ordering::Acquire));
            let before = mailbox.stats();
            // Keep diagnostic mailbox/gateway handles and the token, but
            // destroy the actual runtime and its region/task ownership.
            // The earlier test only withdraws a replacement gateway's
            // liveness while leaving those runtime records intact.
            drop(runtime);
            assert!(!gateway.is_runtime_available());
            assert!(matches!(
                cx.try_register_obligation_checked(ObligationKind::SendPermit, holder),
                Err(ObligationAdmissionError::RuntimeUnavailable)
            ));
            match terminal {
                "commit" => assert!(!token.commit()),
                "abort" => assert!(!token.abort(ObligationAbortReason::Explicit)),
                _ => drop(token),
            }
            assert!(credit.application_finished.load(Ordering::Acquire));
            assert_eq!(mailbox.open_tickets(), 0);
            assert_eq!(
                mailbox.stats(),
                before,
                "no new post or fictitious runtime application"
            );
            assert_eq!(mailbox.len(), usize::from(!materialized));
            assert_eq!(before.reserved, u64::from(materialized));
            assert_eq!(before.refused, 0);
            assert_eq!(before.leaked, 0);
            eprintln!(
                "checked actual Lab teardown materialized={materialized} late_terminal={terminal} open_tickets=0 no_new_posts=true prior_stats={before:?}"
            );
        }
    }
}

#[test]
fn checked_runtime_request_and_cleanup_principals_are_not_stateless() {
    let runtime = crate::runtime::RuntimeBuilder::new()
        .worker_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        // Since d8e81f2cd (3dridc) the block_on caller is registered as a
        // live task, so its checked obligations are admitted and tracked
        // like any holder's and must be resolved.
        let cx = Cx::current().expect("block_on installs its request context");
        let token = cx
            .try_register_obligation_checked(ObligationKind::SendPermit, cx.task_id())
            .expect("the block_on caller is a live checked holder")
            .expect("a runtime request context returns a tracked token");
        assert!(token.commit(), "the live runtime accepts the resolution");
    });
    let mut lab = lab();
    let region = lab.state.create_root_region(Budget::INFINITE);
    let observed = Arc::new(AtomicUsize::new(0));
    let finalizer_observed = Arc::clone(&observed);
    assert!(lab.state.register_async_finalizer(region, async move {
        let cx = Cx::current().expect("inline cleanup installs its restricted runtime context");
        assert!(matches!(
            cx.try_register_obligation_checked(ObligationKind::SendPermit, cx.task_id()),
            Err(ObligationAdmissionError::HolderNotLive)
        ));
        finalizer_observed.fetch_add(1, Ordering::SeqCst);
    }));
    let record = lab.state.region(region).unwrap();
    assert!(record.begin_close(None));
    assert!(record.begin_finalize());
    assert!(lab.state.drive_failed_start_async_finalizer_inline(region));
    assert_eq!(
        observed.load(Ordering::SeqCst),
        1,
        "actual cleanup future executed"
    );
    assert_eq!(lab.state.region(region).unwrap().pending_obligations(), 0);
    assert_eq!(lab.state.pending_obligation_count(), 0);
    assert_eq!(mailbox_of(&lab).len(), 0);
}

#[test]
fn checked_deferred_resolution_releases_quota_without_invoking_notification() {
    let (mut runtime, region, holder, cx) = checked_holder(1);
    let mailbox = mailbox_of(&runtime);
    let liveness = Arc::new(());
    let notifications = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&notifications);
    let gateway = Arc::new(ObligationGateway::new(
        Arc::clone(&mailbox),
        Arc::new(move || {
            observed.fetch_add(1, Ordering::SeqCst);
        }),
        Arc::downgrade(&liveness),
    ));
    let cx = cx.with_obligation_gateway(Some(gateway), None);
    let token = cx
        .try_register_obligation_checked(ObligationKind::SendPermit, holder)
        .unwrap()
        .unwrap();
    assert_eq!(notifications.load(Ordering::SeqCst), 1);
    let (accepted, notification) = token.commit_deferred();
    assert!(accepted);
    assert_eq!(
        runtime.state.region(region).unwrap().pending_obligations(),
        0
    );
    assert_eq!(mailbox.len(), 2);
    assert_eq!(notifications.load(Ordering::SeqCst), 1);
    notification.unwrap().notify();
    assert_eq!(notifications.load(Ordering::SeqCst), 2);
    let token = cx
        .try_register_obligation_checked(ObligationKind::SendPermit, holder)
        .unwrap()
        .unwrap();
    let (accepted, discarded) = token.abort_deferred(ObligationAbortReason::Explicit);
    assert!(accepted);
    drop(discarded);
    assert_eq!(
        notifications.load(Ordering::SeqCst),
        3,
        "discarding deferred work invokes no callback"
    );
    assert_eq!(
        runtime.state.region(region).unwrap().pending_obligations(),
        0
    );
    assert_eq!(runtime.state.drain_obligation_posts(64), 4);
    assert_eq!(mailbox.stats().reserved, 2);
    assert_eq!(mailbox.stats().committed, 1);
    assert_eq!(mailbox.stats().aborted, 1);
    assert_eq!(mailbox.stats().refused, 0);
    assert_eq!(mailbox.open_tickets(), 0);
}

struct PostingDuringAdmissionMetrics {
    cx: Cx,
    remaining: AtomicUsize,
}

impl crate::observability::metrics::MetricsProvider for PostingDuringAdmissionMetrics {
    fn task_spawned(&self, _: RegionId, _: TaskId) {}
    fn task_completed(
        &self,
        _: TaskId,
        _: crate::observability::metrics::OutcomeKind,
        _: std::time::Duration,
    ) {
    }
    fn region_created(&self, _: RegionId, _: Option<RegionId>) {}
    fn region_closed(&self, _: RegionId, _: std::time::Duration) {}
    fn cancellation_requested(&self, _: RegionId, _: crate::types::CancelKind) {}
    fn drain_completed(&self, _: RegionId, _: std::time::Duration) {}
    fn deadline_set(&self, _: RegionId, _: std::time::Duration) {}
    fn deadline_exceeded(&self, _: RegionId) {}
    fn deadline_warning(&self, _: &str, _: &'static str, _: std::time::Duration) {}
    fn deadline_violation(&self, _: &str, _: std::time::Duration) {}
    fn deadline_remaining(&self, _: &str, _: std::time::Duration) {}
    fn checkpoint_interval(&self, _: &str, _: std::time::Duration) {}
    fn task_stuck_detected(&self, _: &str) {}
    fn obligation_created(&self, _: RegionId) {
        let mut remaining = self.remaining.load(Ordering::SeqCst);
        while remaining > 0 {
            if let Err(observed) = self.remaining.compare_exchange_weak(
                remaining,
                remaining - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                remaining = observed;
                continue;
            }
            let token = self
                .cx
                .try_register_obligation(ObligationKind::SendPermit, self.cx.task_id())
                .expect("producer posts while the captured backlog is draining");
            assert!(token.commit());
            break;
        }
    }
    fn obligation_discharged(&self, _: RegionId) {}
    fn obligation_leaked(&self, _: RegionId) {}
    fn scheduler_tick(&self, _: usize, _: std::time::Duration) {}
}

#[test]
fn completion_obligation_drain_captures_once_despite_new_publications() {
    let mut runtime = lab();
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let (holder, _handle) = runtime
        .state
        .create_task(root, Budget::INFINITE, std::future::pending::<()>())
        .expect("live holder");
    let cx = runtime.state.task(holder).unwrap().cx.clone().unwrap();
    let metrics = Arc::new(PostingDuringAdmissionMetrics {
        cx: cx.clone(),
        remaining: AtomicUsize::new(80),
    });
    runtime.state.set_metrics_provider(metrics.clone());
    let mailbox = mailbox_of(&runtime);
    assert!(
        cx.try_register_obligation(ObligationKind::SendPermit, holder)
            .unwrap()
            .commit()
    );
    assert_eq!(mailbox.len(), 2);

    // The first Reserve callback publishes another reserve+commit pair.
    // A reloading/unbounded drain would process 162 posts; the captured
    // prefix must stop after the original two, leaving the new pair live.
    let applied = runtime.state.drain_obligation_posts_before_completion(None);
    assert_eq!(applied, 2);
    assert_eq!(metrics.remaining.load(Ordering::SeqCst), 79);
    assert_eq!(mailbox.len(), 2);
    assert_eq!(mailbox.stats().posted, 4);
    assert_eq!(mailbox.stats().applied, 2);
    metrics.remaining.store(0, Ordering::SeqCst);
    assert_eq!(
        runtime.state.drain_obligation_posts_before_completion(None),
        2
    );
    let stats = mailbox.stats();
    assert_eq!(stats.reserved, 2);
    assert_eq!(stats.committed, 2);
    assert_eq!(stats.refused, 0);
    assert_eq!(mailbox.open_tickets(), 0);
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert!(mailbox.is_empty());
    eprintln!(
        "completion snapshot initial_posts=2 first_applied={applied} queued_after_first=2 final_stats={stats:?}"
    );
}

#[test]
fn register_then_commit_is_applied_through_runtime_state() {
    let mut runtime = lab();
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let observed = Arc::new(AtomicUsize::new(0));
    let observed_in_task = Arc::clone(&observed);
    let (task, _handle) = runtime
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("lab task has a current cx");
            let token = cx
                .try_register_obligation(ObligationKind::SendPermit, cx.task_id())
                .expect("runtime-built cx carries the gateway");
            assert_eq!(token.kind(), ObligationKind::SendPermit);
            assert!(token.commit());
            observed_in_task.fetch_add(1, Ordering::Relaxed);
        })
        .expect("create task");
    runtime.scheduler.lock().schedule(task, 0);
    let mailbox = mailbox_of(&runtime);

    runtime.run_until_quiescent();

    assert_eq!(observed.load(Ordering::Relaxed), 1, "task body ran");
    let stats = mailbox.stats();
    assert_eq!(stats.posted, 2, "reserve + commit");
    assert_eq!(stats.applied, 2);
    assert_eq!(stats.reserved, 1);
    assert_eq!(stats.committed, 1);
    assert_eq!(stats.refused, 0);
    assert_eq!(mailbox.open_tickets(), 0);
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert!(runtime.is_quiescent());
    assert_eq!(runtime.state.leak_count(), 0);
}

#[test]
fn register_then_abort_is_applied_with_the_reason() {
    let mut runtime = lab();
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let (task, _handle) = runtime
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("lab task has a current cx");
            let token = cx
                .try_register_obligation(ObligationKind::SemaphorePermit, cx.task_id())
                .expect("gateway");
            assert!(token.abort(ObligationAbortReason::Cancel));
        })
        .expect("create task");
    runtime.scheduler.lock().schedule(task, 0);
    let mailbox = mailbox_of(&runtime);

    runtime.run_until_quiescent();

    let stats = mailbox.stats();
    assert_eq!(stats.reserved, 1);
    assert_eq!(stats.aborted, 1);
    assert_eq!(stats.refused, 0);
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert_eq!(runtime.state.leak_count(), 0);
    assert!(runtime.is_quiescent());
}

#[test]
fn dropping_an_unresolved_token_is_recorded_as_a_leak() {
    let mut runtime = lab();
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let (task, _handle) = runtime
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("lab task has a current cx");
            let token = cx
                .try_register_obligation(ObligationKind::SendPermit, cx.task_id())
                .expect("gateway");
            // Forgotten on purpose: the drop must post a Leak, never panic.
            drop(token);
        })
        .expect("create task");
    runtime.scheduler.lock().schedule(task, 0);
    let mailbox = mailbox_of(&runtime);

    runtime.run_until_quiescent();

    let stats = mailbox.stats();
    assert_eq!(stats.reserved, 1);
    assert_eq!(stats.leaked, 1, "{stats:?}");
    assert_eq!(stats.refused, 0, "{stats:?}");
    assert_eq!(
        runtime.state.leak_count(),
        1,
        "the runtime's leak policy counted the dropped token exactly once"
    );
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert_eq!(mailbox.open_tickets(), 0);
    let kinds: Vec<TraceEventKind> = runtime
        .state
        .trace_handle()
        .snapshot()
        .into_iter()
        .map(|event| event.kind)
        .filter(|kind| {
            matches!(
                kind,
                TraceEventKind::ObligationLeak | TraceEventKind::ObligationAbort
            )
        })
        .collect();
    assert_eq!(kinds, vec![TraceEventKind::ObligationLeak]);
}

#[test]
fn a_dropped_token_is_auto_aborted_when_the_leak_policy_escalates_to_recover() {
    let mut runtime = lab();
    runtime.state.set_leak_escalation(Some(LeakEscalation::new(
        1,
        ObligationLeakResponse::Recover,
    )));
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let (task, _handle) = runtime
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("lab task has a current cx");
            let token = cx
                .try_register_obligation(ObligationKind::SendPermit, cx.task_id())
                .expect("gateway");
            drop(token);
        })
        .expect("create task");
    runtime.scheduler.lock().schedule(task, 0);
    let mailbox = mailbox_of(&runtime);

    runtime.run_until_quiescent();

    let stats = mailbox.stats();
    assert_eq!(stats.leaked, 1, "{stats:?}");
    assert_eq!(stats.refused, 0, "{stats:?}");
    assert_eq!(
        runtime.state.leak_count(),
        1,
        "the escalation threshold saw it"
    );
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    let kinds: Vec<TraceEventKind> = runtime
        .state
        .trace_handle()
        .snapshot()
        .into_iter()
        .map(|event| event.kind)
        .filter(|kind| {
            matches!(
                kind,
                TraceEventKind::ObligationLeak | TraceEventKind::ObligationAbort
            )
        })
        .collect();
    assert_eq!(
        kinds,
        vec![TraceEventKind::ObligationAbort],
        "Recover aborts the obligation instead of marking it leaked"
    );
    assert!(runtime.is_quiescent());
}

#[test]
fn semaphore_permits_register_and_resolve_runtime_obligations() {
    let mut runtime = lab();
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let (task, _handle) = runtime
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("lab task has a current cx");
            let semaphore = crate::sync::Semaphore::new(4);

            // Released back to the semaphore: the obligation is discharged.
            let permit = semaphore.acquire(&cx, 1).await.expect("acquire");
            drop(permit);

            // Explicit commit is the same discharge on a different path.
            let permit = semaphore.acquire(&cx, 1).await.expect("acquire");
            permit.commit();

            // Forgotten on purpose: capacity is intentionally kept, which
            // is an abort, not a leak.
            let permit = semaphore.acquire(&cx, 1).await.expect("acquire");
            permit.forget();

            // Zero permits hold no capacity, so they mint nothing at all.
            let permit = semaphore.acquire(&cx, 0).await.expect("acquire zero");
            drop(permit);

            // try_acquire has no `Cx` in its signature; it picks the
            // current one up from the task-local.
            let permit = semaphore.try_acquire(1).expect("try_acquire");
            drop(permit);
        })
        .expect("create task");
    runtime.scheduler.lock().schedule(task, 0);
    let mailbox = mailbox_of(&runtime);

    runtime.run_until_quiescent();

    let stats = mailbox.stats();
    assert_eq!(
        stats.reserved, 4,
        "three acquires plus try_acquire; the zero-permit acquire mints nothing: {stats:?}"
    );
    assert_eq!(
        stats.committed, 3,
        "drop, commit and the try_acquire drop all release capacity: {stats:?}"
    );
    assert_eq!(stats.aborted, 1, "forget keeps the capacity: {stats:?}");
    assert_eq!(stats.leaked, 0, "{stats:?}");
    assert_eq!(stats.refused, 0, "{stats:?}");
    assert_eq!(mailbox.open_tickets(), 0);
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert_eq!(runtime.state.leak_count(), 0);
    assert!(runtime.is_quiescent());
}

#[test]
fn a_cx_without_a_runtime_returns_none_and_tracks_nothing() {
    let cx = Cx::for_testing();
    assert!(
        cx.try_register_obligation(ObligationKind::SendPermit, cx.task_id())
            .is_none(),
        "hand-built Cx has no gateway: today's untracked behaviour is preserved"
    );
}

/// br-asupersync-bi2462.14: the stock channel permits go through the
/// seam.
///
/// mpsc reserve+send commits, reserve+abort aborts explicitly,
/// reserve+drop aborts as a cancellation; oneshot reserve+send commits;
/// broadcast reserve+send commits and reserve+drop aborts.
#[test]
fn channel_permits_register_and_resolve_runtime_obligations() {
    let mut runtime = lab();
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let (task, _handle) = runtime
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("lab task has a current cx");

            let (tx, rx) = crate::channel::mpsc::channel::<u8>(4);
            let permit = tx.reserve(&cx).await.expect("mpsc reserve");
            let _ = permit.send(1);
            let permit = tx.reserve(&cx).await.expect("mpsc reserve");
            permit.abort();
            let permit = tx.reserve(&cx).await.expect("mpsc reserve");
            drop(permit);
            drop(rx);

            let (otx, orx) = crate::channel::oneshot::channel::<u8>();
            let permit = otx.reserve(&cx).expect("oneshot reserve");
            permit.send(7).expect("oneshot send");
            drop(orx);

            let (btx, brx) = crate::channel::broadcast::channel::<u8>(4);
            let permit = btx.reserve(&cx).expect("broadcast reserve");
            let _ = permit.send(3);
            let permit = btx.reserve(&cx).expect("broadcast reserve");
            drop(permit);
            drop(brx);
        })
        .expect("create task");
    runtime.scheduler.lock().schedule(task, 0);
    let mailbox = mailbox_of(&runtime);

    runtime.run_until_quiescent();

    let stats = mailbox.stats();
    assert_eq!(stats.reserved, 6, "{stats:?}");
    assert_eq!(
        stats.committed, 3,
        "mpsc send, oneshot send, broadcast send: {stats:?}"
    );
    assert_eq!(
        stats.aborted, 3,
        "mpsc abort, mpsc drop, broadcast drop: {stats:?}"
    );
    assert_eq!(stats.leaked, 0, "{stats:?}");
    assert_eq!(stats.refused, 0, "{stats:?}");
    assert_eq!(mailbox.open_tickets(), 0);
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert_eq!(runtime.state.leak_count(), 0);
    assert!(runtime.is_quiescent());
}

#[test]
fn many_register_commit_rounds_apply_exactly_and_leave_nothing_pending() {
    const ROUNDS: u64 = 10_000;
    let mut runtime = lab();
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let (task, _handle) = runtime
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("lab task has a current cx");
            for _ in 0..ROUNDS {
                let token = cx
                    .try_register_obligation(ObligationKind::SendPermit, cx.task_id())
                    .expect("gateway");
                assert!(token.commit());
            }
        })
        .expect("create task");
    runtime.scheduler.lock().schedule(task, 0);
    let mailbox = mailbox_of(&runtime);

    runtime.run_until_quiescent();

    let stats = mailbox.stats();
    assert_eq!(stats.posted, 2 * ROUNDS);
    assert_eq!(stats.applied, 2 * ROUNDS);
    assert_eq!(stats.reserved, ROUNDS);
    assert_eq!(stats.committed, ROUNDS);
    assert_eq!(stats.refused, 0);
    assert!(mailbox.is_empty());
    assert_eq!(
        mailbox.open_tickets(),
        0,
        "the ticket table does not grow per post"
    );
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert!(runtime.is_quiescent());
}

/// Completes once `flag` is set; parks its waker otherwise so the task
/// stays parked (not re-scheduled) until the test wakes it.
struct WaitForFlag {
    flag: Arc<std::sync::atomic::AtomicBool>,
    waker: Arc<crate::sync::pl::Mutex<Option<std::task::Waker>>>,
}

impl std::future::Future for WaitForFlag {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        if self.flag.load(Ordering::Acquire) {
            std::task::Poll::Ready(())
        } else {
            *self.waker.lock() = Some(cx.waker().clone());
            std::task::Poll::Pending
        }
    }
}

#[test]
fn a_posted_reservation_keeps_the_region_from_looking_quiescent_until_applied() {
    let mut runtime = lab();
    let root = runtime.state.create_root_region(Budget::INFINITE);
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let waker: Arc<crate::sync::pl::Mutex<Option<std::task::Waker>>> =
        Arc::new(crate::sync::pl::Mutex::new(None));
    let (task, _handle) = {
        let flag = Arc::clone(&flag);
        let waker = Arc::clone(&waker);
        runtime
            .state
            .create_task(root, Budget::INFINITE, async move {
                let cx = Cx::current().expect("lab task has a current cx");
                let token = cx
                    .try_register_obligation(ObligationKind::SendPermit, cx.task_id())
                    .expect("gateway");
                // Hold the token while parked, so the reservation is
                // outstanding with no poll able to resolve it.
                WaitForFlag { flag, waker }.await;
                assert!(token.commit());
            })
            .expect("create task")
    };
    runtime.scheduler.lock().schedule(task, 0);
    let mailbox = mailbox_of(&runtime);
    let post_credits = |runtime: &LabRuntime| {
        runtime
            .state
            .region(root)
            .map_or(u32::MAX, |region| region.pending_obligation_post_count())
    };

    // The task polls once, posts Reserve, parks. The reservation is
    // visible as an undrained post, an applied pending obligation, or the
    // region's held credit; the runtime is NOT quiescent.
    runtime.run_until_idle();
    assert_eq!(post_credits(&runtime), 1, "the live token holds one credit");
    assert!(
        !mailbox.is_empty() || runtime.state.pending_obligation_count() >= 1,
        "reservation must be posted or applied while the token lives"
    );
    assert!(!runtime.is_quiescent());

    flag.store(true, Ordering::Release);
    if let Some(waker) = waker.lock().take() {
        waker.wake();
    }
    runtime.run_until_quiescent();
    assert_eq!(mailbox.stats().committed, 1);
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert_eq!(post_credits(&runtime), 0, "credit released with the token");
    assert!(runtime.is_quiescent());
}

/// What a region does while the kernel still runs an operation of a task that
/// has ended: it reports no leak, and it does not close before the settlement.
/// Every leak would panic here.
#[test]
fn a_kernel_operation_outlives_its_task_and_holds_the_region() {
    for (completion, reserve_applied_first) in [
        (crate::types::Outcome::Ok(()), true),
        (crate::types::Outcome::Ok(()), false),
        (
            crate::types::Outcome::Cancelled(crate::types::CancelReason::user("stop")),
            true,
        ),
        (
            crate::types::Outcome::Cancelled(crate::types::CancelReason::user("stop")),
            false,
        ),
    ] {
        let (mut runtime, region, holder, cx) = checked_holder(4);
        runtime
            .state
            .set_obligation_leak_response(ObligationLeakResponse::Panic);
        let mailbox = mailbox_of(&runtime);
        let token = cx.register_kernel_io().expect("a live task in a runtime");
        assert_eq!(token.kind(), ObligationKind::IoOp);
        if reserve_applied_first {
            assert_eq!(runtime.state.drain_obligation_posts(64), 1);
        }

        assert!(
            !token.is_orphaned(),
            "its task can still collect the result"
        );
        assert!(runtime.state.complete_task(holder, completion.clone()));
        let _effects = runtime.state.task_completed(holder);
        assert!(runtime.state.task(holder).is_none());
        assert_eq!(runtime.state.pending_obligation_count(), 1);
        assert!(
            !token.is_orphaned(),
            "another task of the open region may still collect the result"
        );
        assert_eq!(runtime.check_invariants(), vec![], "{completion:?}");

        assert!(runtime.state.region(region).unwrap().begin_close(None));
        runtime.state.advance_region_state(region);
        let record = runtime.state.region(region).expect("the region waits");
        assert_eq!(
            record.state(),
            crate::record::region::RegionState::Finalizing
        );
        assert_eq!(record.pending_obligations(), 1);
        assert!(token.is_orphaned());
        assert!(!runtime.is_quiescent());
        // Nothing but the settlement ends the wait, however often it is asked.
        runtime.state.advance_region_state(region);
        assert!(runtime.state.region(region).is_some());

        assert!(token.commit());
        assert!(
            runtime.state.region(region).is_some(),
            "the runtime has not applied the settlement yet"
        );
        runtime.state.drain_obligation_posts(64);
        assert!(runtime.state.region(region).is_none(), "closed at last");
        assert_eq!(runtime.state.leak_count(), 0);
        let stats = mailbox.stats();
        assert_eq!((stats.reserved, stats.committed), (1, 1), "{stats:?}");
        assert_eq!((stats.leaked, stats.refused), (0, 0), "{stats:?}");
        assert_eq!(mailbox.open_tickets(), 0);
        assert_eq!(runtime.state.pending_obligation_count(), 0);
        assert!(runtime.is_quiescent());
    }
}

/// The same task end with an ordinary obligation is the leak it always was.
#[test]
fn an_ordinary_obligation_beside_a_kernel_operation_still_leaks() {
    let (mut runtime, region, holder, cx) = checked_holder(4);
    let kernel = cx.register_kernel_io().expect("a live task in a runtime");
    let ordinary = cx
        .try_register_obligation_checked(ObligationKind::SendPermit, holder)
        .unwrap()
        .unwrap();
    complete_transfer_holder(&mut runtime, holder);
    assert_eq!(runtime.state.leak_count(), 1);
    assert!(!ordinary.commit(), "the task's end has settled it");
    assert_eq!(runtime.state.pending_obligation_count(), 1);
    assert_eq!(
        runtime.state.region(region).unwrap().pending_obligations(),
        1
    );
    assert!(kernel.commit());
    runtime.state.drain_obligation_posts(64);
    assert_eq!(runtime.state.leak_count(), 1);
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert_eq!(mailbox_of(&runtime).stats().refused, 0);
}

#[test]
fn a_kernel_operation_takes_nothing_from_the_obligation_limit() {
    let (mut runtime, region, holder, cx) = checked_holder(1);
    let first = cx.register_kernel_io().expect("below the limit");
    let second = cx.register_kernel_io().expect("beside the limit");
    let ordinary = cx
        .try_register_obligation_checked(ObligationKind::Lease, holder)
        .expect("the whole limit is left")
        .unwrap();
    let third = cx.register_kernel_io().expect("above the limit");
    assert_eq!(
        cx.try_register_obligation_checked(ObligationKind::Lease, holder)
            .unwrap_err(),
        ObligationAdmissionError::LimitReached { limit: 1, live: 1 }
    );
    let live = |runtime: &LabRuntime| runtime.state.region(region).unwrap().pending_obligations();
    assert_eq!(live(&runtime), 4);
    assert!(first.commit());
    assert!(second.abort(ObligationAbortReason::Cancel));
    assert_eq!(live(&runtime), 2);
    assert!(ordinary.commit());
    let again = cx
        .try_register_obligation_checked(ObligationKind::Lease, holder)
        .expect("only the ordinary one had used the limit")
        .unwrap();
    assert!(third.commit());
    assert!(again.commit());
    assert_eq!(live(&runtime), 0);
    runtime.state.drain_obligation_posts(64);
    let stats = mailbox_of(&runtime).stats();
    assert_eq!(
        (stats.reserved, stats.committed, stats.aborted),
        (5, 4, 1),
        "{stats:?}"
    );
    assert_eq!((stats.leaked, stats.refused), (0, 0), "{stats:?}");
}

/// A task that writes while its region drains gives the kernel a buffer too.
#[test]
fn a_draining_region_accepts_a_kernel_operation_of_a_live_task_only() {
    let (mut runtime, region, holder, cx) = checked_holder(4);
    let record = runtime.state.region(region).unwrap();
    assert!(record.begin_close(None));
    assert!(record.begin_drain());
    assert_eq!(
        cx.try_register_obligation_checked(ObligationKind::SendPermit, holder)
            .unwrap_err(),
        ObligationAdmissionError::RegionClosed
    );
    let token = cx.register_kernel_io().expect("cleanup may still write");
    complete_transfer_holder(&mut runtime, holder);
    assert!(
        cx.register_kernel_io().is_none(),
        "a retained context of a task that has ended starts nothing"
    );
    assert!(token.is_orphaned());
    assert!(runtime.state.region(region).is_some(), "the region waits");
    assert!(token.abort(ObligationAbortReason::Cancel));
    runtime.state.drain_obligation_posts(64);
    assert!(runtime.state.region(region).is_none());
    assert_eq!(runtime.state.leak_count(), 0);
    assert!(
        cx.register_kernel_io().is_none(),
        "the region has closed, and the context still names it"
    );
}

#[test]
fn a_kernel_operation_stays_with_its_region() {
    let (mut runtime, region, _holder, cx) = checked_holder(4);
    let (_target, destination) = transfer_holder(&mut runtime, region);
    let token = cx.register_kernel_io().expect("a live task in a runtime");
    let (reason, token) = token.try_transfer(&destination).unwrap_err().into_parts();
    assert_eq!(reason, ObligationTransferError::SourceNotChecked);
    assert!(token.commit());
    runtime.state.drain_obligation_posts(64);
    assert_eq!(runtime.state.pending_obligation_count(), 0);
    assert!(Cx::for_testing().register_kernel_io().is_none());
}

/// A task that waits for the kernel is no futurelock: another task cannot free
/// it, and the detector would panic in every lab run that waits long enough.
#[test]
fn waiting_for_the_kernel_is_no_futurelock() {
    for kernel in [true, false] {
        let mut runtime = LabRuntime::new(
            LabConfig::new(0xD1_0002)
                .max_steps(4_096)
                .futurelock_max_idle_steps(8)
                .panic_on_futurelock(false),
        );
        let root = runtime.state.create_root_region(Budget::INFINITE);
        let (waiting, _handle) = runtime
            .state
            .create_task(root, Budget::INFINITE, async move {
                let cx = Cx::current().expect("lab task has a current cx");
                let _held = if kernel {
                    cx.register_kernel_io()
                } else {
                    cx.try_register_obligation_checked(ObligationKind::SendPermit, cx.task_id())
                        .unwrap()
                };
                std::future::pending::<()>().await;
            })
            .expect("create task");
        let (busy, _handle) = runtime
            .state
            .create_task(root, Budget::INFINITE, async {
                for _ in 0..64 {
                    crate::runtime::yield_now().await;
                }
            })
            .expect("create task");
        runtime.scheduler.lock().schedule(waiting, 0);
        runtime.scheduler.lock().schedule(busy, 0);
        runtime.run_until_idle();
        let futurelocks = runtime
            .check_invariants()
            .into_iter()
            .filter(|violation| {
                matches!(
                    violation,
                    crate::lab::runtime::InvariantViolation::Futurelock { task, .. } if *task == waiting
                )
            })
            .count();
        assert_eq!(futurelocks, usize::from(!kernel));
    }
}
