//! Asks each command of `asupersync`, `atp` and `atpd` and each guardrail script about a healthy and
//! about a broken subject (asupersync-bi2462.262). A command that gives both the same answer has
//! examined neither. `scripts/run_cli_contrast_e2e.sh` runs this file. The commands of `frankenlab`
//! are in `frankenlab/tests/cli_contrast.rs`.

#![cfg(target_os = "linux")]
#![recursion_limit = "256"]

#[path = "cli_contrast_e2e/atp_files.rs"]
mod atp_files;
#[path = "cli_contrast_e2e/atp_program.rs"]
mod atp_program;
#[path = "cli_contrast_e2e/atpd.rs"]
mod atpd;
#[path = "support/cli_contrast.rs"]
mod cli_contrast;
#[path = "cli_contrast_e2e/examples.rs"]
mod examples;
#[path = "cli_contrast_e2e/guardrails.rs"]
mod guardrails;
#[path = "cli_contrast_e2e/live.rs"]
mod live;
#[path = "cli_contrast_e2e/services.rs"]
mod services;
#[path = "cli_contrast_e2e/workspace.rs"]
mod workspace;

use cli_contrast::{
    Ask, Program, Row, check, commands, demand, fixture, lines_for, missing, row, rows_of,
};

/// The bead about commands that cannot tell the two subjects apart. Its rows are red until then.
const GAP: &str = "asupersync-bi2462.320";

const ASUPERSYNC: Program = Program {
    name: "asupersync",
    path: env!("CARGO_BIN_EXE_asupersync"),
    options: &["--format", "json"],
};
const ATP: Program = Program {
    name: "atp",
    path: env!("CARGO_BIN_EXE_atp"),
    options: &[],
};
const ATPD: Program = Program {
    name: "atpd",
    path: env!("CARGO_BIN_EXE_atpd"),
    options: atpd::OPTIONS,
};
const PYTHON: Program = Program {
    name: "python3",
    path: "python3",
    options: &[],
};
const PROGRAMS: &[Program] = &[ASUPERSYNC, ATP, ATPD, PYTHON];

type Tables = &'static [&'static [Row]];

const OF_ASUPERSYNC: Tables = &[
    workspace::TRACE,
    workspace::LAB,
    workspace::DOCTOR,
    workspace::REMOTE,
];
const OF_ASUPERSYNC_ATP: Tables = &[
    atp_files::FILES,
    atp_files::LOCAL,
    atp_files::GAPS,
    services::RELAY,
    services::MAILBOX,
    services::SERVICES,
    services::GAPS,
];
const OF_ATP: Tables = &[atp_program::PROGRAM, atp_program::LOCAL, live::LIVE];
const OF_ATPD: Tables = &[atpd::DAEMON, atpd::GAPS];

/// Prints the commands of the program, for the script, and compares them with the rows.
fn covered(program: Program, tables: &[&[Row]]) {
    let shipped = commands(program);
    for command in &shipped {
        println!("CLI_COMMAND {} {command}", program.name);
    }
    let wrong = missing(&shipped, &tables.concat());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn every_command_has_a_row() {
    covered(ASUPERSYNC, &[OF_ASUPERSYNC, OF_ASUPERSYNC_ATP].concat());
    covered(ATP, OF_ATP);
    covered(ATPD, OF_ATPD);
}

fn look(program: Program, scenario: &str, test: &str, tables: Tables) {
    check(PROGRAMS, program, scenario, test, &rows_of(tables, false));
}

#[test]
fn asupersync_examines_its_subject() {
    let test = "asupersync_examines_its_subject";
    look(ASUPERSYNC, "E2E-CONTRAST-ASUPERSYNC", test, OF_ASUPERSYNC);
}

#[test]
fn asupersync_atp_examines_its_subject() {
    let test = "asupersync_atp_examines_its_subject";
    let scenario = "E2E-CONTRAST-ASUPERSYNC-ATP";
    look(ASUPERSYNC, scenario, test, OF_ASUPERSYNC_ATP);
}

#[test]
fn atp_examines_its_subject() {
    let test = "atp_examines_its_subject";
    look(ATP, "E2E-CONTRAST-ATP", test, OF_ATP);
}

#[test]
fn atpd_examines_its_subject() {
    let test = "atpd_examines_its_subject";
    look(ATPD, "E2E-CONTRAST-ATPD", test, OF_ATPD);
}

#[test]
fn the_guardrail_scripts_examine_their_subject() {
    let test = "the_guardrail_scripts_examine_their_subject";
    let scenario = "E2E-CONTRAST-GUARDRAILS";
    look(PYTHON, scenario, test, &[guardrails::GUARDRAILS]);
}

#[test]
fn the_examples_in_the_help_work() {
    let test = "the_examples_in_the_help_work";
    let scenario = "E2E-CONTRAST-EXAMPLES";
    look(ASUPERSYNC, scenario, test, &[examples::EXAMPLES]);
}

#[test]
fn known_gaps_of_asupersync() {
    let test = "known_gaps_of_asupersync";
    let rows = rows_of(&[OF_ASUPERSYNC, OF_ASUPERSYNC_ATP].concat(), true);
    check(
        PROGRAMS,
        ASUPERSYNC,
        "E2E-CONTRAST-ASUPERSYNC-GAPS",
        test,
        &rows,
    );
}

#[test]
fn known_gaps_of_atpd() {
    let test = "known_gaps_of_atpd";
    let rows = rows_of(OF_ATPD, true);
    check(PROGRAMS, ATPD, "E2E-CONTRAST-ATPD-GAPS", test, &rows);
}

/// Rows that would pass if this file looked at nothing itself. Each has to be red, and to say why.
#[test]
fn a_wrong_row_is_red() {
    let wrong = |row: Row, verdict: &str, reason: &str| {
        let lines = lines_for(PROGRAMS, ASUPERSYNC, &[row]);
        assert_eq!(lines[0]["verdict"], verdict, "{}", lines[0]);
        let error = lines[0]["error"].as_str().expect("an error");
        assert!(error.contains(reason), "{error}");
        let red = std::panic::catch_unwind(|| demand(&lines));
        assert!(red.is_err(), "a red row that nobody notices: {error}");
    };
    let same = Ask::Files(
        |place| workspace::trace(place, "run.trace", &workspace::events()),
        "run.trace",
    );
    wrong(
        row(
            "trace info",
            "none",
            same,
            [0, 0],
            "/event_count",
            ["3", "2"],
        ),
        "OutputsAreEqual",
        "the outputs are equal",
    );
    let another_event = Ask::Files(workspace::two_traces, "b.trace");
    wrong(
        row(
            "trace events",
            "another event, but not one less",
            another_event,
            [0, 0],
            "/2/index",
            ["2", "-"],
        ),
        "OnlySomethingElseDiffers",
        "only something else differs",
    );
    let nobody = Ask::Files(
        |_| (),
        "throughput --target 127.0.0.1:9 --duration 1 --iterations 1 --concurrency 1 \
         --transfer-size 4096 --output-dir reports",
    );
    wrong(
        row("atp bench", "none", nobody, [0, 2], "!/type", ["-", "*"]),
        "NotRun",
        "the row names no bead",
    );
    wrong(
        fixture("doctor scenario-coverage-pack-contract", ""),
        "WronglyDeclared",
        "no `data_source`",
    );

    let without_start = missing(&commands(ATPD), &atpd::DAEMON[1..]);
    assert_eq!(without_start, ["`start` is shipped and has no row"]);
}
