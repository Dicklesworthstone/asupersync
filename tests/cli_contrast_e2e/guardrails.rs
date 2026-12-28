//! The five guardrail scripts of the swarm runbook, each about a snapshot of this moment.
//!
//! What a snapshot looks like comes from the example in the contract of the script.

use crate::cli_contrast::{Ask, Place, Row, row};
use chrono::{SecondsFormat, TimeDelta, Utc};
use serde_json::{Value, json};
use std::path::Path;

const CLOSEOUT: &str = include_str!("../../artifacts/swarm_lane_closeout_receipt_contract_v1.json");
const QUIET_PHASE: &str = include_str!("../../artifacts/rch_quiet_phase_receipt_contract_v1.json");
const LEASE: &str = include_str!("../../artifacts/reservation_lease_watchdog_contract_v1.json");
const GRAPH: &str = include_str!("../../artifacts/tracker_graph_drift_report_contract_v1.json");

fn minutes_from_now(minutes: i64) -> Value {
    let moment = Utc::now() + TimeDelta::minutes(minutes);
    json!(moment.to_rfc3339_opts(SecondsFormat::Secs, true))
}

/// Writes the snapshot as `scripts/swarm_live_snapshot.py` does.
fn snapshot(place: &Place, kind: &str, state: &Value) {
    let scripts = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts");
    std::os::unix::fs::symlink(scripts, place.path("scripts")).expect("a link to the scripts");
    let snapshot = json!({
        "schema_version": "swarm-live-snapshot-v1",
        "kind": kind,
        "generated_at": minutes_from_now(0),
        "sources": [],
        "fixture": state,
    });
    place.write("snapshot.json", snapshot.to_string());
}

/// The example of a contract, with only this scenario.
fn example(contract: &str, scenario: &str) -> Value {
    let mut contract: Value = serde_json::from_str(contract).expect("a contract");
    let mut state = contract["fixture"].take();
    let scenarios = state["scenarios"].as_array_mut().expect("scenarios");
    scenarios.retain(|known| known["scenario_id"] == scenario);
    assert_eq!(scenarios.len(), 1, "{scenario}");
    state
}

fn reaper(place: &Place) {
    let days = if place.broken { 30 } else { 1 };
    let state = json!({
        "schema_version": "stale-in-progress-bead-reaper-fixture-v1",
        "inactivity_threshold_seconds": 7 * 24 * 3600,
        "active_agents": [{"name": "RedLake", "active": false}],
        "issues": [{
            "id": "demo-1",
            "title": "A bead that somebody has claimed",
            "status": "in_progress",
            "assignee": "RedLake",
            "updated_at": minutes_from_now(-days * 24 * 60),
        }],
    });
    snapshot(place, "reaper", &state);
}

fn graph(place: &Place) {
    let mut state = example(GRAPH, "consistent-actionable");
    let scenario = &mut state["scenarios"][0];
    for part in ["br_ready", "br_list", "bv_next", "bv_triage"] {
        scenario[part]["generated_at"] = minutes_from_now(0);
    }
    if place.broken {
        scenario["br_ready"]["issues"][0]["id"] = json!("demo-1");
    }
    snapshot(place, "graph-drift", &state);
}

fn lease(place: &Place) {
    let mut state = example(LEASE, "sufficient-ttl");
    let lane = &mut state["scenario_defaults"];
    lane["current_time"] = minutes_from_now(0);
    let held = lane["active_reservations"].as_array_mut();
    let held = held.expect("reservations");
    for reservation in &mut *held {
        reservation["expires_at"] = minutes_from_now(120);
    }
    if place.broken {
        held[0]["expires_at"] = minutes_from_now(2);
    }
    snapshot(place, "lease", &state);
}

fn closeout(place: &Place) {
    let mut state = example(CLOSEOUT, "successful-lane");
    if place.broken {
        state["scenario_defaults"]["proof_commands"][0]["exit_code"] = json!(101);
    }
    snapshot(place, "closeout", &state);
}

fn quiet_phase(place: &Place) {
    let mut state = example(QUIET_PHASE, "successful-cold-clippy");
    let log = &mut state["scenario_defaults"]["log_excerpt"];
    let text = log.as_str().expect("a log").to_owned();
    assert!(text.contains(" exit=0 "), "{text}");
    if place.broken {
        *log = json!(text.replace(" exit=0 ", " exit=101 "));
    }
    snapshot(place, "quiet-phase", &state);
}

/// A guardrail reports: it ends with 0 whatever it finds.
const fn guardrail(
    script: &'static str,
    defect: &'static str,
    prepare: fn(&Place),
    says: [&'static str; 2],
) -> Row {
    let ask = Ask::Files(prepare, "--live snapshot.json");
    row(script, defect, ask, [0, 0], "/rows/0/classification", says)
}

pub const GUARDRAILS: &[Row] = &[
    guardrail(
        "scripts/stale_in_progress_bead_reaper.py",
        "nobody has touched the bead for a month",
        reaper,
        ["recent-update-excluded", "stale-reopen-candidate"],
    ),
    guardrail(
        "scripts/tracker_graph_drift_report.py",
        "bv recommends a bead that is not ready",
        graph,
        ["consistent-actionable", "br-bv-actionable-mismatch"],
    ),
    guardrail(
        "scripts/reservation_lease_watchdog.py",
        "a reservation ends in two minutes",
        lease,
        ["sufficient-ttl", "renew-needed"],
    ),
    guardrail(
        "scripts/swarm_lane_closeout_receipt.py",
        "the run that proves the work was red",
        closeout,
        ["admissible-closeout", "failed-proof-cited-green"],
    ),
    guardrail(
        "scripts/rch_quiet_phase_receipt.py",
        "the remote command ended with 101",
        quiet_phase,
        [
            "remote-success-with-quiet-progress",
            "remote-command-failed",
        ],
    ),
];
