//! Runs every `asupersync doctor` command in a healthy and in a broken workspace.
//!
//! An operator runs `doctor` when something is wrong. A command that gives both workspaces the
//! same answer has examined neither, so it has to say that it prints a built-in example
//! (asupersync-bi2462.228).

#![cfg(feature = "cli")]
#![allow(missing_docs)]

use asupersync::cli::doctor::{
    DOCTOR_EVIDENCE_SCHEMA_VERSION, DoctorEvidenceBundle, RuntimeArtifact,
    core_diagnostics_report_bundle,
};
use asupersync::observability::{TaskConsoleWireSnapshot, TaskSummaryWire};
use asupersync::types::Time;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// What an operator may expect from a doctor command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    /// It examines the workspace or a file in it: the two answers differ.
    Examined,
    /// It prints a built-in example, and its output says so before anything else.
    Example,
    /// It prints a contract or catalogue. That is the same everywhere and judges nothing.
    Reference,
}

use Answer::{Examined, Example, Reference};

/// Every doctor command. A new one has to be entered here with what it really does.
const COMMANDS: &[(&[&str], Answer)] = &[
    (&["scan"], Examined),
    (&["scan-workspace"], Examined),
    (&["analyze-invariants"], Examined),
    (&["analyze-lock-contention"], Examined),
    (&["wasm-dependency-audit"], Examined),
    (&["explain", "--bundle", "bundle.json"], Examined),
    (
        &["task-console-view", "--snapshot", "snapshot.json"],
        Examined,
    ),
    (
        &[
            "franken-export",
            "--report",
            "report.json",
            "--out-dir",
            "out",
        ],
        Examined,
    ),
    (
        &["package-cli", "--source-binary", "tool", "--out-dir", "out"],
        Examined,
    ),
    (&["validate-fixture"], Example),
    (&["report"], Example),
    (&["report-export", "--out-dir", "out"], Example),
    (&["franken-export", "--out-dir", "out"], Example),
    (&["evidence-timeline-smoke"], Example),
    (&["scenario-coverage-pack-smoke"], Example),
    (&["stress-soak-smoke"], Example),
    (&["swarm-status"], Example),
    (&["recipe-list"], Reference),
    (&["operator-model"], Reference),
    (&["screen-contracts"], Reference),
    (&["logging-contract"], Reference),
    (&["remediation-contract"], Reference),
    (&["report-contract"], Reference),
    (&["evidence-timeline-contract"], Reference),
    (&["scenario-coverage-pack-contract"], Reference),
    (&["stress-soak-contract"], Reference),
];

/// Has a scope, cancellation and a two-phase send, which `analyze-invariants` looks for.
/// The commands read this source; nothing compiles it.
const HEALTHY_LIB: &str = "\
use asupersync::channel::mpsc::Sender;
use asupersync::cx::{Cx, Scope};
use asupersync::types::CancelReason;

pub async fn send_one(cx: &Cx, _scope: &Scope<'_>, sender: &Sender<u32>) -> Option<CancelReason> {
    match sender.reserve(cx).await {
        Ok(permit) => {
            permit.send(1);
            None
        }
        Err(_) => cx.cancel_reason(),
    }
}
";

/// Has none of these, and takes the same two locks in opposite orders.
const BROKEN_LIB: &str = "\
use std::sync::Mutex;

pub fn sum(a: &Mutex<u32>, b: &Mutex<u32>) -> u32 {
    let left = a.lock().unwrap();
    let right = b.lock().unwrap();
    *left + *right
}

pub fn difference(a: &Mutex<u32>, b: &Mutex<u32>) -> u32 {
    let right = b.lock().unwrap();
    let left = a.lock().unwrap();
    *left - *right
}
";

fn write(root: &Path, name: &str, content: &str) {
    std::fs::write(root.join(name), content).unwrap_or_else(|err| panic!("write {name}: {err}"));
}

fn healthy_workspace(root: &Path) {
    std::fs::create_dir(root.join("src")).expect("create src");
    write(root, "src/lib.rs", HEALTHY_LIB);
    // `[workspace]` keeps cargo from looking for one above the temporary directory.
    write(
        root,
        "Cargo.toml",
        "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
    );
    let bundle = DoctorEvidenceBundle {
        schema_version: DOCTOR_EVIDENCE_SCHEMA_VERSION.to_string(),
        bundle_id: "bundle-healthy".to_string(),
        run_id: "run-healthy".to_string(),
        source_profile: "two-workspaces".to_string(),
        generated_by: "doctor_two_workspaces".to_string(),
        artifacts: vec![RuntimeArtifact {
            artifact_id: "log-1".to_string(),
            artifact_type: "structured_log".to_string(),
            source_path: "logs/run.json".to_string(),
            replay_pointer: "asupersync lab run".to_string(),
            content: r#"{"correlation_id":"corr-1","scenario_id":"smoke","seed":"7","outcome_class":"success","summary":"finished"}"#
                .to_string(),
        }],
    };
    let bundle = serde_json::to_string(&bundle).expect("serialize bundle");
    write(root, "bundle.json", &bundle);
    let summary = TaskSummaryWire {
        total_tasks: 0,
        created: 0,
        running: 0,
        cancelling: 0,
        completed: 0,
        stuck_count: 0,
        by_region: Vec::new(),
    };
    let snapshot = TaskConsoleWireSnapshot::new(Time::from_nanos(1), summary, Vec::new());
    let snapshot = snapshot.to_json().expect("serialize snapshot");
    write(root, "snapshot.json", &snapshot);
    let report = &core_diagnostics_report_bundle().fixtures[0].report;
    let report = serde_json::to_string(report).expect("serialize report");
    write(root, "report.json", &report);
    write(root, "tool", "a program");
}

/// The manifest and the input files are damaged, the source takes locks in opposite orders, and
/// the program to package is missing.
fn broken_workspace(root: &Path) {
    std::fs::create_dir(root.join("src")).expect("create src");
    write(root, "src/lib.rs", BROKEN_LIB);
    write(root, "Cargo.toml", "[package\nname = \"sample\"\n");
    for name in ["bundle.json", "snapshot.json", "report.json"] {
        write(root, name, "{ not json");
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Run {
    exit: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Runs a doctor command inside `workspace`, so that no path tells the two workspaces apart.
fn doctor(workspace: &Path, format: &str, command: &[&str]) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_asupersync"))
        .current_dir(workspace)
        .args(["--format", format, "doctor"])
        .args(command)
        .output()
        .expect("run asupersync doctor");
    Run {
        exit: output.status.code(),
        stdout: String::from_utf8(output.stdout).expect("utf8 stdout"),
        stderr: String::from_utf8(output.stderr).expect("utf8 stderr"),
    }
}

#[test]
fn every_doctor_command_examines_the_workspace_or_says_it_prints_an_example() {
    let healthy = tempfile::tempdir().expect("healthy workspace");
    let broken = tempfile::tempdir().expect("broken workspace");
    healthy_workspace(healthy.path());
    broken_workspace(broken.path());

    let mut wrong = Vec::new();
    for &(command, answer) in COMMANDS {
        for format in ["json", "human"] {
            let good = doctor(healthy.path(), format, command);
            let bad = doctor(broken.path(), format, command);
            let example = if format == "json" {
                serde_json::from_str::<Value>(&good.stdout)
                    .is_ok_and(|value| value["data_source"] == "fixture")
            } else {
                let first_line = good.stdout.lines().next().unwrap_or_default();
                first_line.starts_with("Data source: fixture")
            };
            println!(
                "{command:?} {format}: exit healthy={:?} broken={:?} differ={} example={example}",
                good.exit,
                bad.exit,
                good != bad,
            );
            let as_expected = good.exit == Some(0)
                && match answer {
                    Examined => good != bad && !example,
                    Example => example,
                    Reference => good == bad && !example,
                };
            if !as_expected {
                wrong.push(format!("{command:?} {format} is not {answer:?}: {good:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `report` prints the current time, so two outputs always differ. What has to differ is the verdict.
#[test]
fn a_report_on_the_workspace_and_its_runs_tells_the_two_apart() {
    let healthy = tempfile::tempdir().expect("healthy workspace");
    let broken = tempfile::tempdir().expect("broken workspace");
    healthy_workspace(healthy.path());
    broken_workspace(broken.path());

    let verdict = |workspace: &Path| {
        let run = doctor(workspace, "json", &["report", "--root", "."]);
        assert_eq!(run.exit, Some(0), "{run:?}");
        let output = serde_json::from_str::<Value>(&run.stdout).expect("json report");
        assert!(output.get("data_source").is_none() && output.get("fixture_id").is_none());
        assert_eq!(output["examined"]["workspace"]["root"], ".");
        assert_eq!(output["examined"]["evidence"], Value::Null);
        output["report"].clone()
    };
    let good = verdict(healthy.path());
    assert_eq!(good["summary"]["status"], "healthy");
    assert_eq!(good["findings"], serde_json::json!([]));
    let bad = verdict(broken.path());
    assert_eq!(bad["summary"]["status"], "failed");
    let title = bad["findings"][0]["title"].as_str().expect("title");
    assert!(title.starts_with("Cargo.toml:1:"), "{title}");

    let run = doctor(healthy.path(), "human", &["report", "--root", "."]);
    assert!(
        run.stdout.contains("\nRun evidence: not examined"),
        "{run:?}"
    );
    let run = doctor(
        broken.path(),
        "json",
        &["report", "--bundle", "bundle.json"],
    );
    assert_ne!(run.exit, Some(0), "a bundle that is not JSON: {run:?}");
}

/// `franken-export` reads what `report` printed, and one failed and one passed run stay apart.
#[test]
fn a_report_on_real_runs_can_be_exported() {
    let workspace = tempfile::tempdir().expect("workspace");
    healthy_workspace(workspace.path());
    let artifact = |name: &str, outcome: &str| {
        serde_json::json!({
            "artifact_id": name,
            "artifact_type": "structured_log",
            "source_path": format!("logs/{name}.json"),
            "replay_pointer": "asupersync lab run",
            "content": serde_json::json!({
                "correlation_id": name, "outcome": outcome, "summary": "the run ended"
            }).to_string(),
        })
    };
    let bundle = serde_json::json!({
        "schema_version": DOCTOR_EVIDENCE_SCHEMA_VERSION,
        "bundle_id": "bundle-mixed",
        "run_id": "run-mixed",
        "source_profile": "two-workspaces",
        "generated_by": "doctor_two_workspaces",
        "artifacts": [artifact("a-failed", "failed"), artifact("b-passed", "passed")],
    });
    write(workspace.path(), "mixed.json", &bundle.to_string());

    let report = ["report", "--root", ".", "--bundle", "mixed.json"];
    let report = doctor(workspace.path(), "json", &report);
    assert_eq!(report.exit, Some(0), "{report:?}");
    write(workspace.path(), "mixed-report.json", &report.stdout);
    let report = serde_json::from_str::<Value>(&report.stdout).expect("json report");
    assert_eq!(report["report"]["summary"]["status"], "failed");
    let generated_at = &report["report"]["provenance"]["generated_at"];
    let generated_at = generated_at.as_str().expect("time");
    let generated_at = asupersync::time::UtcTimestamp::parse_rfc3339(generated_at).expect("time");

    let export = [
        "franken-export",
        "--report",
        "mixed-report.json",
        "--out-dir",
        "mixed-out",
    ];
    let export = doctor(workspace.path(), "json", &export);
    assert_eq!(export.exit, Some(0), "{export:?}");
    let export = serde_json::from_str::<Value>(&export.stdout).expect("json export");
    assert!(export.get("data_source").is_none(), "{export}");
    let ledger = export["exports"][0]["evidence_jsonl"]
        .as_str()
        .expect("path");
    let ledger = std::fs::read_to_string(workspace.path().join(ledger)).expect("read ledger");
    let entries = ledger
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("ledger entry"))
        .collect::<Vec<_>>();
    let actions = entries.iter().map(|entry| entry["a"].clone());
    // the failed run, the passed run, and the scan of the workspace
    assert_eq!(actions.collect::<Vec<_>>(), ["hold", "promote", "promote"]);
    for entry in &entries {
        assert_eq!(entry["ts"], generated_at.unix_millis(), "{entry}");
    }
}

#[test]
fn every_doctor_command_is_listed_here() {
    let help = Command::new(env!("CARGO_BIN_EXE_asupersync"))
        .args(["doctor", "--help"])
        .output()
        .expect("run asupersync doctor --help");
    let help = String::from_utf8(help.stdout).expect("utf8 help");
    let (_, commands) = help.split_once("Commands:").expect("list of commands");
    let shipped = commands
        .lines()
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter(|line| line.starts_with("  ") && !line.starts_with("   "))
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| *name != "help")
        .collect::<BTreeSet<_>>();
    let listed = COMMANDS
        .iter()
        .map(|(command, _)| command[0])
        .collect::<BTreeSet<_>>();
    assert_eq!(shipped, listed);
}
