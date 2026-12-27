//! Journeys through the documents and command-line tools, as a reader takes them.
//!
//! Each scenario prints rows behind `E2E_ROW `, one JSON object per step.
//! Suite: asupersync-bi2462.294.13. Its other scenarios join this file together
//! with the repairs that they prove.

#![cfg(unix)]

use asupersync::Cx;
use asupersync::channel::session::tracked_channel;
use asupersync::cx::ChildRegionSpec;
use asupersync::runtime::RuntimeBuilder;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const GUIDE: &str = "docs/distributed_and_otp_building_blocks.md";
const API_MAP: &str = "artifacts/api_surface_map_v1.json";
const ERROR_CODES: &str = "docs/error_codes/registry.json";
/// The longest that one example may run, without its build.
const RUN_LIMIT: Duration = Duration::from_secs(60);
/// The same for the tests of one file.
const TESTS_LIMIT: Duration = Duration::from_secs(600);
const BUILD_LIMIT: Duration = Duration::from_secs(5400);

/// Of two cargo commands with one target folder the second waits for the first, and that would
/// count as time that its program runs. So the scenarios that start cargo take turns.
static CARGO: Mutex<()> = Mutex::new(());

fn cargo_turn() -> MutexGuard<'static, ()> {
    CARGO.lock().unwrap_or_else(PoisonError::into_inner)
}

fn read(file: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(file)).expect(file)
}

/// What one section of the guide tells its reader to run.
#[derive(Debug, Default)]
struct Step {
    example: String,
    line: usize,
    command: String,
    output: String,
}

/// The steps in the sections that `readme` links to, by the anchor of the section.
fn steps_behind(readme: &str, guide: &str) -> BTreeMap<String, Step> {
    let mut steps: BTreeMap<String, Step> = BTreeMap::new();
    let mut anchor = String::new();
    let mut fence = None;
    for (number, line) in (1..).zip(guide.lines()) {
        if let Some(language) = line.strip_prefix("```") {
            fence = fence.is_none().then_some(language);
            continue;
        }
        match fence {
            Some("bash") => {
                let step = steps.entry(anchor.clone()).or_default();
                assert!(step.command.is_empty(), "{GUIDE}:{number}: one command");
                step.line = number;
                line.clone_into(&mut step.command);
            }
            Some("text") => {
                let step = steps.entry(anchor.clone()).or_default();
                step.output.push_str(line);
                step.output.push('\n');
            }
            Some(_) => {}
            None => {
                if let Some(title) = line.strip_prefix("## ") {
                    anchor = title.to_lowercase().replace(' ', "-");
                } else if line.starts_with("Example: [") {
                    let link = line.split_once("](../").map(|(_, link)| link);
                    let file = link.and_then(|link| link.strip_suffix(')'));
                    file.expect("a link to the example")
                        .clone_into(&mut steps.entry(anchor.clone()).or_default().example);
                }
            }
        }
    }
    steps.retain(|anchor, _| readme.contains(&format!("](./{GUIDE}#{anchor})")));
    steps
}

struct Run {
    /// `None` when the program was still running at the limit.
    status: Option<ExitStatus>,
    stdout: String,
    stderr: String,
    /// Processes of the program that were still there after it had ended.
    children_left: usize,
}

fn run_cargo(arguments: &[&str], limit: Duration) -> Run {
    run(Command::new(env!("CARGO")).args(arguments), limit)
}

/// Runs a program as a process group of its own, so that no child escapes the check.
fn run(program: &mut Command, limit: Duration) -> Run {
    let folder = tempfile::tempdir().expect("a folder for the output");
    let path = |name: &str| folder.path().join(name);
    let mut child = program
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(Stdio::null())
        .stdout(File::create(path("stdout")).expect("stdout"))
        .stderr(File::create(path("stderr")).expect("stderr"))
        .process_group(0)
        .spawn()
        .expect("the program starts");
    let group = child.id().to_string();
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait for the program") {
            break Some(status);
        }
        if started.elapsed() > limit {
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let left = Command::new("pgrep")
        .args(["-g", &group])
        .output()
        .expect("pgrep starts");
    let children_left = String::from_utf8_lossy(&left.stdout).lines().count();
    if children_left > 0 {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{group}")])
            .status();
        let _ = child.wait();
    }
    let text = |name| {
        String::from_utf8_lossy(&std::fs::read(path(name)).expect("the output")).into_owned()
    };
    Run {
        status,
        stdout: text("stdout"),
        stderr: text("stderr"),
        children_left,
    }
}

#[test]
fn e2e_cli_10_a_reader_of_the_readme_finds_and_runs_each_building_block() {
    let _turn = cargo_turn();
    let steps = steps_behind(&read("README.md"), &read(GUIDE));
    assert_eq!(
        steps.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "dynamic-supervision",
            "event-manager",
            "global-names",
            "process-groups",
            "runtime-inspector",
            "typed-remote-calls",
        ],
        "README.md links to these sections of the guide, and each has an example"
    );

    let mut failures = Vec::new();
    for (anchor, step) in &steps {
        let name = Path::new(&step.example).file_stem().expect("a file name");
        let words: Vec<&str> = step.command.split(' ').collect();
        assert_eq!(
            words[..4],
            ["cargo", "run", "--example", name.to_str().expect("UTF-8")],
            "{GUIDE}:{} runs the example that it links to",
            step.line
        );
        assert!(read(&step.example).contains(&step.command));

        // Build first, so that the limit is one for the program alone.
        let build: Vec<&str> = std::iter::once("build")
            .chain(words[2..].iter().copied())
            .collect();
        let built = run_cargo(&build, BUILD_LIMIT);
        let started = Instant::now();
        let ran = run_cargo(&words[1..], RUN_LIMIT);
        let succeeded = ran.status.is_some_and(|status| status.success());
        let passed = succeeded && ran.stdout == step.output && ran.children_left == 0;
        println!(
            "E2E_ROW {}",
            json!({
                "schema_version": 1,
                "bead_id": "asupersync-bi2462.282",
                "scenario_id": "E2E-CLI-10",
                "step": anchor,
                "commit": std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned()),
                "doc_file": GUIDE,
                "doc_line": step.line,
                "command": step.command,
                "output": ran.stdout,
                "expected_outcome": "passed",
                "observed_outcome": if passed { "passed" } else { "failed" },
                "exit_code": ran.status.and_then(|status| status.code()),
                "duration_ms": u64::try_from(started.elapsed().as_millis()).ok(),
                "children_left": ran.children_left,
            })
        );
        if !passed {
            failures.push(format!(
                "{anchor}: `{}` ended with {:?}, {} processes left, stdout {:?}, stderr:\n{}\nbuild:\n{}",
                step.command, ran.status, ran.children_left, ran.stdout, ran.stderr, built.stderr
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// How many tests the output of `cargo test` says have passed.
fn tests_passed(stdout: &str) -> u64 {
    stdout
        .lines()
        .filter_map(|line| line.strip_prefix("test result: ok. ")?.split(' ').next())
        .filter_map(|count| count.parse::<u64>().ok())
        .sum()
}

#[test]
fn e2e_cli_09_every_entry_point_of_the_api_map_builds_and_runs() {
    let _turn = cargo_turn();
    let map: Value = serde_json::from_str(&read(API_MAP)).expect(API_MAP);
    let mut by_command: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    for entry in map["entry_points"].as_array().expect("entry points") {
        let command = entry["example"]["command"].as_str().expect("a command");
        by_command.entry(command).or_default().push(entry);
    }
    assert!(!by_command.is_empty(), "{API_MAP} has entry points");

    let mut failures = Vec::new();
    for (command, entries) in &by_command {
        let words: Vec<&str> = command.split(' ').collect();
        let (build, limit) = match words[1] {
            "run" => (vec!["build"], RUN_LIMIT),
            "test" => (vec!["test", "--no-run"], TESTS_LIMIT),
            other => panic!("cargo {other} runs no entry point"),
        };
        // Build first, so that the limit is one for the program alone.
        let build: Vec<&str> = build
            .into_iter()
            .chain(words[2..].iter().copied())
            .collect();
        let built_in = Instant::now();
        let built = run_cargo(&build, BUILD_LIMIT);
        let build_ms = u64::try_from(built_in.elapsed().as_millis()).ok();
        let started = Instant::now();
        let ran = run_cargo(&words[1..], limit);
        let duration_ms = u64::try_from(started.elapsed().as_millis()).ok();
        let tests = (words[1] == "test").then(|| tests_passed(&ran.stdout));
        let passed = ran.status.is_some_and(|status| status.success())
            && ran.children_left == 0
            && tests != Some(0);
        for entry in entries {
            println!(
                "E2E_ROW {}",
                json!({
                    "schema_version": 1,
                    "bead_id": "asupersync-bi2462.283",
                    "scenario_id": "E2E-CLI-09",
                    "step": entry["use_case"],
                    "commit": std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned()),
                    "entry_point": entry["symbol"],
                    "target": entry["example"]["path"],
                    "command": command,
                    "expected_outcome": "passed",
                    "observed_outcome": if passed { "passed" } else { "failed" },
                    "exit_code": ran.status.and_then(|status| status.code()),
                    "tests_passed": tests,
                    "build_ms": build_ms,
                    "duration_ms": duration_ms,
                    "children_left": ran.children_left,
                })
            );
        }
        if !passed {
            failures.push(format!(
                "`{command}` ended with {:?}, {} processes left, {tests:?} tests passed, stdout:\n{}\nstderr:\n{}\nbuild:\n{}",
                ran.status, ran.children_left, ran.stdout, ran.stderr, built.stderr
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// Control: Cargo has no target for a file that no `mod` names, as two entry points once were.
#[test]
fn a_file_that_nothing_compiles_is_no_entry_point() {
    let _turn = cargo_turn();
    let orphan = "real_raptorq_scheduler_e2e_tests";
    for kind in ["--example", "--test"] {
        let ran = run_cargo(&["build", kind, orphan], RUN_LIMIT);
        assert!(
            ran.status.is_some_and(|status| !status.success()) && ran.stderr.contains(orphan),
            "{:?}: {}",
            ran.status,
            ran.stderr
        );
    }
}

/// Tells a second start of this program what becomes of its permit.
const PERMIT_ENDS_BY: &str = "E2E_CLI_09_PERMIT_ENDS_BY";

/// The program of a reader: it reserves a place in a channel, and then the permit is sent,
/// aborted, or forgotten.
fn permit_program(end: &str) {
    let runtime = RuntimeBuilder::current_thread().build().expect("a runtime");
    runtime.block_on(async {
        let cx = Cx::current().expect("the main task has a context");
        let region = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("a child region");
        let (sender, _receiver) = tracked_channel::<u8>(1);
        let permit = sender.reserve(region.cx()).await.expect("a free place");
        match end {
            "send" => assert!(permit.send(7).is_ok(), "the receiver is there"),
            "abort" => {
                let _proof = permit.abort();
            }
            _ => drop(permit),
        }
        region.close().await.expect("the region closes");
    });
}

#[test]
fn e2e_cli_09_the_page_of_a_printed_code_ends_the_leak() {
    if let Ok(end) = std::env::var(PERMIT_ENDS_BY) {
        return permit_program(&end);
    }
    let registry: Value = serde_json::from_str(&read(ERROR_CODES)).expect(ERROR_CODES);
    let mut failures = Vec::new();
    // The page of the code says that each reserve needs a matching commit or abort.
    for (step, end, leaks) in [
        ("a permit that is forgotten", "drop", true),
        ("a permit that is sent", "send", false),
        ("a permit that is aborted", "abort", false),
    ] {
        let ran = run(
            Command::new(std::env::current_exe().expect("the path of this program"))
                .args(["--exact", "--nocapture"])
                .arg("e2e_cli_09_the_page_of_a_printed_code_ends_the_leak")
                .env(PERMIT_ENDS_BY, end),
            RUN_LIMIT,
        );
        let code = ran
            .stderr
            .split_once("[ASUP-")
            .and_then(|(_, rest)| rest.split_once(']'))
            .map(|(number, _)| format!("ASUP-{number}"));
        let entry = registry["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .find(|entry| code.as_deref() == entry["code"].as_str());
        let page = entry.and_then(|entry| entry["doc_path"].as_str());
        let fix = page.map(read).and_then(|page| {
            let (_, fix) = page.split_once("\n## Fix\n")?;
            Some(fix.split("\n## ").next()?.to_owned())
        });
        let succeeded = ran.status.is_some_and(|status| status.success());
        let passed = if leaks {
            !succeeded
                && code.as_deref() == Some("ASUP-E101")
                && entry.is_some_and(|entry| entry["status"] == "live")
                && fix.is_some_and(|fix| fix.contains("matching commit or abort"))
        } else {
            succeeded && code.is_none() && tests_passed(&ran.stdout) == 1
        };
        println!(
            "E2E_ROW {}",
            json!({
                "schema_version": 1,
                "bead_id": "asupersync-bi2462.283",
                "scenario_id": "E2E-CLI-09",
                "step": step,
                "commit": std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned()),
                "target": file!(),
                "expected_outcome": "passed",
                "observed_outcome": if passed { "passed" } else { "failed" },
                "exit_code": ran.status.and_then(|status| status.code()),
                "code": code,
                "page": page,
            })
        );
        if !passed {
            failures.push(format!(
                "{step}: {:?}, code {code:?}, page {page:?}, stderr:\n{}",
                ran.status, ran.stderr
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// Control: without its link in the README a reader does not find the example.
#[test]
fn a_section_without_a_link_is_not_found() {
    let (readme, guide) = (read("README.md"), read(GUIDE));
    let all = steps_behind(&readme, &guide);
    for anchor in all.keys() {
        let unlinked = readme.replace(&format!("](./{GUIDE}#{anchor})"), "]");
        let found = steps_behind(&unlinked, &guide);
        assert!(!found.contains_key(anchor), "{anchor}");
        assert_eq!(found.len() + 1, all.len(), "{anchor}");
    }
}

/// `atp trace` answers from the whole trace, or says what is missing (scenario of bi2462.294.4).
#[test]
fn e2e_gate_09_trace_commands_do_not_pass_over_what_they_lack() {
    use asupersync::trace::file::write_trace;
    use asupersync::trace::replay::{CompactTaskId, ReplayEvent, TraceMetadata};

    let folder = tempfile::tempdir().expect("a folder for the traces");
    let trace = |name: &str, events: &[ReplayEvent]| {
        let path = folder.path().join(name);
        write_trace(&path, &TraceMetadata::new(7), events).expect("write the trace");
        path.into_os_string().into_string().expect("UTF-8")
    };
    let advance = |from: u64, to: u64| ReplayEvent::TimeAdvanced {
        from_nanos: from * 1_000_000,
        to_nanos: to * 1_000_000,
    };
    // 150 steps of a millisecond, a task at 5 s, the end at 9 s.
    let mut events: Vec<ReplayEvent> = (0..150).map(|ms| advance(ms, ms + 1)).collect();
    events.extend([
        advance(150, 5_000),
        ReplayEvent::TaskScheduled {
            task: CompactTaskId(7),
            at_tick: 1,
        },
        advance(5_000, 9_000),
    ]);
    let long = trace("long", &events);
    let untimed = trace("untimed", &[ReplayEvent::RngSeed { seed: 7 }]);
    let empty = trace("empty", &[]);

    let timeline = |window: &'static [&'static str]| {
        let mut arguments = vec!["timeline", &long, "--format", "json"];
        arguments.extend(window);
        arguments
    };
    let compare = |a, b, metric| vec!["compare", a, b, "--metrics", metric];
    // Each step with the places in its answer that decide it; no places: it must be refused.
    let steps = [
        (
            "a late window",
            timeline(&["--window", "4:6"]),
            vec![
                ("/timeline/events/0/index", json!(150)),
                ("/timeline/events/1/event", json!("TaskScheduled")),
                ("/timeline/events/2", json!(null)),
            ],
        ),
        (
            "control: the first window",
            timeline(&["--window", "0:0.01"]),
            vec![
                ("/timeline/events/0/index", json!(0)),
                ("/timeline/events/9/index", json!(9)),
                ("/timeline/events/10", json!(null)),
            ],
        ),
        (
            "a trace with more events than one timeline shows",
            timeline(&[]),
            vec![
                ("/timeline/events/99/index", json!(99)),
                ("/timeline/events/100", json!(null)),
                ("/timeline/events_in_window", json!(153)),
            ],
        ),
        (
            "a duration that one trace does not have",
            compare(&long, &untimed, "duration_nanos"),
            vec![
                ("/results/0/trace_a_value", json!(9e9)),
                ("/results/0/trace_b_value", json!(null)),
                ("/results/0/difference", json!(null)),
                ("/results/0/percentage_change", json!(null)),
            ],
        ),
        (
            "a change from zero",
            compare(&empty, &long, "event_count"),
            vec![
                ("/results/0/difference", json!(153.0)),
                ("/results/0/percentage_change", json!(null)),
            ],
        ),
        (
            "control: a metric that both traces have",
            compare(&untimed, &long, "event_count"),
            vec![
                ("/results/0/difference", json!(152.0)),
                ("/results/0/percentage_change", json!(15_200.0)),
            ],
        ),
        (
            "an unknown metric",
            compare(&long, &untimed, "event_count,no_such_metric"),
            vec![],
        ),
    ];

    let mut failures = Vec::new();
    for (step, arguments, expected) in steps {
        let output = Command::new(env!("CARGO_BIN_EXE_asupersync"))
            .args(["atp", "trace"])
            .args(&arguments)
            .stdin(Stdio::null())
            .output()
            .expect("asupersync starts");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let passed = if expected.is_empty() {
            output.status.code() == Some(1)
                && stdout.is_empty()
                && stderr.contains("'no_such_metric' not supported")
        } else {
            let answer: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_default();
            let found = |place| answer.pointer(place).cloned().unwrap_or_default();
            output.status.success()
                && answer.is_object()
                && expected.iter().all(|(place, value)| found(place) == *value)
        };
        println!(
            "E2E_ROW {}",
            json!({
                "schema_version": 1,
                "bead_id": "asupersync-bi2462.233",
                "scenario_id": "E2E-GATE-09",
                "step": step,
                "commit": std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned()),
                "command": format!("asupersync atp trace {}", arguments.join(" ")),
                "expected_outcome": "passed",
                "observed_outcome": if passed { "passed" } else { "failed" },
                "exit_code": output.status.code(),
            })
        );
        if !passed {
            failures.push(format!(
                "{step}: {}, expected {expected:?}, stdout:\n{stdout}\nstderr:\n{stderr}",
                output.status
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}
