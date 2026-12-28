//! Each command of `frankenlab`, asked about a healthy and about a broken subject
//! (asupersync-bi2462.262). `scripts/run_cli_contrast_e2e.sh` runs this file.

#![cfg(unix)]

#[allow(dead_code)]
#[path = "../../tests/support/cli_contrast.rs"]
mod cli_contrast;

use asupersync::config::EncodingConfig;
use asupersync::remote::NodeId;
use asupersync::runtime::RuntimeBuilder;
use asupersync::trace::TraceEvent;
use asupersync::trace::distributed::{LogicalTime, VectorClock};
use asupersync::trace::raptorq_journal_writer::{
    DurableTraceJournal, DurableTraceJournalConfig, stripe_file_name,
};
use asupersync::types::Time;
use cli_contrast::{Ask, Place, Program, Row, check, commands, known_gap, missing, row};
use cli_contrast::{rows_of, worker_that_fails_once};

const FRANKENLAB: Program = Program {
    name: "frankenlab",
    path: env!("CARGO_BIN_EXE_frankenlab"),
    options: &["--json"],
};
const PROGRAMS: &[Program] = &[FRANKENLAB];

/// The healthy supervisor may restart its worker once, the broken one never.
fn scenario(place: &Place) {
    let scenario = worker_that_fails_once(u8::from(!place.broken));
    place.write("scenario.yaml", &scenario);
    // `demo` looks into this folder.
    place.write("scenarios/one.yaml", &scenario);
}

/// The broken lab has no worker.
fn lab(place: &Place) {
    let scenario =
        |workers| format!("schema_version: 1\nid: small\nlab: {{worker_count: {workers}}}\n");
    place.plant("scenario.yaml", scenario(1), scenario(0));
    place.plant("scenarios/one.yaml", scenario(1), scenario(0));
}

/// Two tasks are cancelled at every poll. In the broken scenario another worker fails before that.
fn cancelled(place: &Place) {
    let failing = "  - {name: owner, role: supervisor, properties: {max_restarts: 0}}\n  \
                   - {name: child, role: worker, properties: {fail_times: 1}}\n";
    let scenario = format!(
        "id: cancelled\n\
         lab: {{seed: 17, worker_count: 2}}\n\
         chaos: {{preset: \"off\"}}\n\
         participants:\n  \
         - {{name: swarm, role: swarm, properties: {{tasks: 2}}}}\n\
         {}cancellation: {{strategy: all_points}}\n",
        if place.broken { failing } else { "" }
    );
    place.write("scenario.yaml", scenario);
}

/// A lease goes to its second holder too early, because the clock of the grantor jumps ahead. The
/// clock of a second grantor does the same, but not in the broken scenario.
fn wrong_clocks(place: &Place) {
    let second = "  - {at_ms: 25, action: clock_skew, args: {host: k, skew_ms: 75}}\n";
    let scenario = format!(
        "id: wrong-clocks\n\
         lab: {{seed: 42, worker_count: 1, max_steps: 100000}}\n\
         chaos: {{preset: \"off\"}}\n\
         participants:\n  \
         - {{name: g, role: lease-grantor}}\n  \
         - {{name: k, role: lease-grantor}}\n  \
         - {{name: g1, role: lease-holder, properties: {{margin_ms: 0}}}}\n  \
         - {{name: k1, role: lease-holder, properties: {{margin_ms: 0}}}}\n  \
         - {{name: g2, role: lease-holder, properties: {{start_ms: 5, renew_ms: 30}}}}\n  \
         - {{name: k2, role: lease-holder, properties: {{start_ms: 5, renew_ms: 30}}}}\n\
         faults:\n  \
         - {{at_ms: 10, action: disk_pressure, args: {{path: target/a, bytes: 1024}}}}\n  \
         - {{at_ms: 20, action: clock_skew, args: {{host: g, skew_ms: 70}}}}\n\
         {}",
        if place.broken { "" } else { second }
    );
    place.write("scenario.yaml", scenario);
}

/// `package` keeps a failure. The broken subject has none.
fn failure(place: &Place) {
    let scenario = worker_that_fails_once(u8::from(place.broken));
    place.write("scenario.yaml", scenario);
}

/// Three files hold a checkpoint, and any two of them are enough. Of the broken journal one is left.
fn journal(place: &Place) {
    let journal = DurableTraceJournal::new(DurableTraceJournalConfig {
        directory: place.path("journal"),
        encoding: EncodingConfig::default(),
        repair_count: 4,
        stripe_count: 3,
    });
    std::fs::create_dir(place.path("journal")).expect("create the journal folder");
    let runtime = RuntimeBuilder::current_thread().build().expect("a runtime");
    let checkpoint: Vec<u8> = (0..40_000_u32).map(|at| at.to_le_bytes()[0]).collect();
    runtime.block_on(runtime.handle().spawn(async move {
        journal
            .record_epoch(7, &checkpoint)
            .await
            .expect("record a checkpoint");
    }));
    if place.broken {
        for stripe in [0, 1] {
            let file = place.path("journal").join(stripe_file_name(7, stripe));
            std::fs::remove_file(file).expect("lose a file of the journal");
        }
    }
}

/// Two receivers get their message, each from a send of its own. In the broken trace both depend on
/// the first send.
fn deliveries(place: &Place) {
    let after = |clock: &VectorClock, node: &str| {
        let mut clock = clock.clone();
        clock.increment(&NodeId::new(node));
        clock
    };
    let start = VectorClock::new();
    let sends = [after(&start, "x"), after(&start, "y")];
    let got = [
        after(&sends[0], "a"),
        after(&sends[usize::from(!place.broken)], "b"),
    ];
    let [x, y] = sends.map(LogicalTime::Vector);
    let [a, b] = got.map(LogicalTime::Vector);
    let trace = [
        TraceEvent::io_result(1, Time::ZERO, 10, 4).with_logical_time(x),
        TraceEvent::io_result(2, Time::ZERO, 20, 4).with_logical_time(y),
        TraceEvent::user_trace(3, Time::ZERO, "delivered-a").with_logical_time(a),
        TraceEvent::user_trace(4, Time::ZERO, "delivered-b").with_logical_time(b),
    ];
    let trace = serde_json::to_vec(&trace).expect("a trace");
    place.write("trace.json", trace);
}

/// The bead about commands that give both subjects the same answer today.
const GAP: &str = "asupersync-bi2462.320";
const NEVER_RESTARTED: &str = "the worker is never restarted";

const ROWS: &[Row] = &[
    row(
        "run",
        NEVER_RESTARTED,
        Ask::Files(scenario, "scenario.yaml"),
        [0, 1],
        "/passed",
        ["true", "false"],
    ),
    row(
        "validate",
        "a lab without a worker",
        Ask::Files(lab, "scenario.yaml"),
        [0, 1],
        "/valid",
        ["true", "false"],
    ),
    // Replaying is about the same run again, so the exit code stays 0. The verdict is a field.
    known_gap(
        GAP,
        row(
            "replay",
            NEVER_RESTARTED,
            Ask::Files(scenario, "scenario.yaml"),
            [0, 0],
            "/passed",
            ["true", "false"],
        ),
    ),
    row(
        "explore",
        NEVER_RESTARTED,
        Ask::Files(scenario, "scenario.yaml --seeds 3"),
        [0, 1],
        "/failed",
        ["0", "3"],
    ),
    known_gap(
        GAP,
        row(
            "explore",
            "a search without a seed",
            Ask::Steps(|place| {
                place.write("scenario.yaml", worker_that_fails_once(1));
                let seeds = if place.broken { "0" } else { "3" };
                place.ask(&format!("scenario.yaml --seeds {seeds}"))
            }),
            [0, 1],
            "/passed",
            ["3", "0"],
        ),
    ),
    row(
        "cancel",
        "a worker fails although nothing was cancelled",
        Ask::Files(cancelled, "scenario.yaml"),
        [0, 1],
        "/termination",
        ["completed", "baseline_failed"],
    ),
    row(
        "minimize",
        "only one of the two wrong clocks",
        Ask::Files(wrong_clocks, "scenario.yaml"),
        [0, 0],
        "/outcome/minimized_fault_indices",
        ["[1,2]", "[1]"],
    ),
    row(
        "package",
        "a scenario without a failure",
        Ask::Files(failure, "scenario.yaml --out package"),
        [0, 1],
        "/seed",
        ["42", "-"],
    ),
    row(
        "demo validate",
        "a lab without a worker",
        Ask::Files(lab, ""),
        [0, 1],
        "~\"valid\": ",
        ["true", "false"],
    ),
    row(
        "demo run",
        NEVER_RESTARTED,
        Ask::Files(scenario, ""),
        [0, 1],
        "~Result: ",
        ["pass, as expected", "-"],
    ),
    row(
        "demo explore",
        NEVER_RESTARTED,
        Ask::Files(scenario, ""),
        [0, 1],
        "~\"failed\": ",
        ["0,", "50,"],
    ),
    row(
        "demo all",
        NEVER_RESTARTED,
        Ask::Files(scenario, ""),
        [0, 1],
        "~Every scenario is valid and gave ",
        ["the result it is expected to give.", "-"],
    ),
    row(
        "trace-recover",
        "two of the three files of the journal are lost",
        Ask::Files(journal, "journal"),
        [0, 1],
        "/recovered",
        ["true", "false"],
    ),
    row(
        "ldfi",
        "one lost message stops both deliveries",
        Ask::Files(deliveries, "trace.json"),
        [0, 0],
        "/hypotheses/0",
        ["[1,2]", "[1]"],
    ),
];

#[test]
fn every_command_of_frankenlab_has_a_row() {
    let wrong = missing(&commands(FRANKENLAB), ROWS);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn frankenlab_examines_its_subject() {
    check(
        PROGRAMS,
        FRANKENLAB,
        "E2E-CONTRAST-FRANKENLAB",
        "frankenlab_examines_its_subject",
        &rows_of(&[ROWS], false),
    );
}

#[test]
fn known_gaps_of_frankenlab() {
    check(
        PROGRAMS,
        FRANKENLAB,
        "E2E-CONTRAST-FRANKENLAB-GAPS",
        "known_gaps_of_frankenlab",
        &rows_of(&[ROWS], true),
    );
}
