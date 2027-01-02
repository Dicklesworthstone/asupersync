//! Exercises include composition, minimization, failure packages and the demo
//! through the compiled FrankenLab CLI.

use asupersync::lab::scenario::Scenario;
use asupersync::lab::scenario_runner::ScenarioRunner;
use asupersync::trace::IncidentBundle;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn directory(label: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "scenario_includes_{label}_{}_{}",
        std::process::id(),
        NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&path).expect("create scenario directory");
    path
}

fn write(root: &Path, name: &str, source: &str) -> PathBuf {
    let path = root.join(name);
    fs::write(&path, source).expect("write scenario");
    path
}

fn run(command: &str, path: &Path, resolve: bool, arguments: &[&str]) -> Output {
    let mut cli = Command::new(env!("CARGO_BIN_EXE_frankenlab"));
    cli.arg(command).arg(path).arg("--json");
    if resolve {
        cli.arg("--resolve-includes");
    }
    cli.args(arguments).output().expect("run FrankenLab")
}

fn successful_json(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON command report")
}

fn workload(root: &Path) {
    write(
        root,
        "workload.yaml",
        "lab: {seed: 17, worker_count: 2}\nparticipants:\n  - name: swarm\n    role: swarm\n    properties: {tasks: 2}\ncancellation: {strategy: all_points}\n",
    );
}

fn exact_workload(root: &Path) -> PathBuf {
    write(
        root,
        "exact.yaml",
        "id: exact-cli\nlab: {seed: 17, worker_count: 1}\nchaos: {preset: off}\nparticipants:\n  - name: first\n    role: sender\n    properties: {messages: 1}\n  - name: second\n    role: sender\n    properties: {messages: 1}\n  - name: sink\n    role: receiver\n    properties: {capacity: 1}\n",
    )
}

/// The command in the report of a failed run, typed as it stands, gives the same failure with the
/// seed of that run and with the included file (asupersync-bi2462.357).
#[cfg(unix)]
#[test]
fn the_printed_command_repeats_a_failed_run() {
    let dir = directory("the reader's repeat");
    write(
        &dir,
        "workers.yaml",
        "participants:\n  - {name: owner, role: supervisor, properties: {max_restarts: 0}}\n  - {name: child, role: worker, properties: {fail_times: 1}}\n",
    );
    let path = write(
        &dir,
        "one failure.yaml",
        "id: one-failure\ninclude: [{path: workers.yaml}]\nlab: {seed: 42, worker_count: 1}\nchaos: {preset: \"off\"}\n",
    );
    let mut folders = vec![
        Path::new(env!("CARGO_BIN_EXE_frankenlab"))
            .parent()
            .expect("a folder")
            .to_path_buf(),
    ];
    folders.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    let folders = std::env::join_paths(folders).expect("PATH");
    let type_in = |command: &str| {
        let mut shell = Command::new("sh");
        shell.args(["-c", command]).env("PATH", &folders);
        shell.output().expect("run the shell")
    };

    let first = run("run", &path, true, &["--seed", "99"]);
    let report: Value = serde_json::from_slice(&first.stdout).expect("the report");
    assert_eq!(report["passed"], false, "{report:#}");
    let command = report["replay_metadata"]["repro_command"]
        .as_str()
        .expect("a command");
    let again = type_in(&format!("{command} --json"));
    let repeated: Value = serde_json::from_slice(&again.stdout).unwrap_or(Value::Null);
    assert_eq!(repeated, report, "{command}");
    assert_eq!(repeated["seed"], 99);
    assert_eq!(again.status.code(), first.status.code());

    // A person reads the same command.
    let text = String::from_utf8(type_in(command).stdout).expect("UTF-8");
    let repeat = text.lines().find_map(|line| line.strip_prefix("Repeat: "));
    assert_eq!(repeat, Some(command), "{text}");
}

#[test]
fn exact_search_exhaustion_requires_real_work_and_preserves_seeded_mode() {
    let dir = directory("exact_complete");
    let path = write(
        &dir,
        "complete.yaml",
        "id: exact-complete\nlab: {seed: 17, worker_count: 1}\nchaos: {preset: off}\nparticipants:\n  - name: sink\n    role: receiver\n",
    );
    let exact = successful_json(&run("explore", &path, false, &["--exact"]));
    assert_eq!(exact["schema"], "scenario-schedule-exploration-v1");
    assert_eq!(exact["passed"], true);
    assert_eq!(exact["termination"], "search_exhausted");
    assert_eq!(exact["pending_prefixes"], 0);
    assert!(exact["progress"]["runs"].as_u64().unwrap() > 0);
    assert!(exact["runs"][0]["steps"].as_u64().unwrap() > 0);
    assert_eq!(exact["runs"][0]["complete_receipt"], true);

    let seeded = successful_json(&run("explore", &path, false, &["--seeds", "2"]));
    assert_eq!(seeded["seeds_explored"], 2);
    assert_eq!(seeded["failed"], 0);
    let conflicting = run("explore", &path, false, &["--exact", "--seeds", "2"]);
    assert!(
        !conflicting.status.success(),
        "explicit search modes conflict"
    );
    let missing_mode = run("explore", &path, false, &["--max-runs", "2"]);
    assert!(
        !missing_mode.status.success(),
        "exact limits require --exact"
    );
}

#[test]
fn exact_cli_checkpoint_resumes_remaining_work_without_claiming_verified_history() {
    let dir = directory("exact_resume");
    let path = exact_workload(&dir);
    let first_checkpoint = dir.join("first.bin");
    let first = run(
        "explore",
        &path,
        false,
        &[
            "--exact",
            "--max-runs",
            "1",
            "--checkpoint-out",
            first_checkpoint.to_str().unwrap(),
        ],
    );
    assert!(!first.status.success(), "a limited search must not pass");
    let first_report: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(first_report["progress"]["runs"], 1);
    assert_eq!(first_report["termination"], "run_limit");
    assert!(first_report["pending_prefixes"].as_u64().unwrap() > 0);
    assert_eq!(first_report["scenario_failed"], 0);
    let original_checkpoint = fs::read(&first_checkpoint).unwrap();

    let second_checkpoint = dir.join("second.bin");
    let second = run(
        "explore",
        &path,
        false,
        &[
            "--exact",
            "--max-runs",
            "1",
            "--resume",
            first_checkpoint.to_str().unwrap(),
            "--checkpoint-out",
            second_checkpoint.to_str().unwrap(),
        ],
    );
    assert!(
        !second.status.success(),
        "loaded historical observations remain unverified"
    );
    let second_report: Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(second_report["progress"]["runs"], 2);
    assert_eq!(second_report["runs"].as_array().unwrap().len(), 1);
    assert_eq!(second_report["historical_progress_verified"], false);
    assert_eq!(second_report["passed"], false);
    assert_ne!(fs::read(&second_checkpoint).unwrap(), original_checkpoint);

    let overwrite = run(
        "explore",
        &path,
        false,
        &[
            "--exact",
            "--checkpoint-out",
            first_checkpoint.to_str().unwrap(),
        ],
    );
    assert!(!overwrite.status.success());
    assert!(String::from_utf8_lossy(&overwrite.stderr).contains("already exists"));
    assert_eq!(fs::read(&first_checkpoint).unwrap(), original_checkpoint);

    let too_large = run(
        "explore",
        &path,
        false,
        &[
            "--exact",
            "--resume",
            first_checkpoint.to_str().unwrap(),
            "--checkpoint-max-bytes",
            "32",
        ],
    );
    assert!(!too_large.status.success());
    assert!(String::from_utf8_lossy(&too_large.stderr).contains("byte limit"));

    let changed = fs::read_to_string(&path)
        .unwrap()
        .replace("messages: 1", "messages: 2");
    let changed_path = write(&dir, "changed.yaml", &changed);
    let mismatch = run(
        "explore",
        &changed_path,
        false,
        &["--exact", "--resume", first_checkpoint.to_str().unwrap()],
    );
    assert!(!mismatch.status.success());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("WorkloadMismatch"));
}

#[test]
fn exact_cli_refuses_unsupported_models_and_preserves_real_workload_failures() {
    let dir = directory("exact_failure");
    let unsupported = write(
        &dir,
        "multi.yaml",
        "id: multi\nlab: {worker_count: 2}\nparticipants:\n  - name: sink\n    role: receiver\n",
    );
    let result = run("explore", &unsupported, false, &["--exact"]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("MultipleWorkers"));

    let failed = write(
        &dir,
        "failed.yaml",
        "id: failed-worker\nlab: {worker_count: 1}\nchaos: {preset: off}\nparticipants:\n  - name: owner\n    role: supervisor\n    properties: {max_restarts: 0}\n  - name: child\n    role: worker\n    properties: {fail_times: 1}\n",
    );
    let result = run("explore", &failed, false, &["--exact"]);
    assert!(!result.status.success());
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["passed"], false);
    assert_eq!(report["scenario_failed"], 1);
    assert_eq!(report["termination"], "stopped");
    let violations = report["runs"][0]["invariant_violations"].as_array();
    assert_ne!(violations.unwrap().len(), 0);
}

#[test]
fn exact_cli_exports_a_complete_run_and_replays_its_saved_seed_in_a_new_process() {
    let dir = directory("portable_schedule");
    let path = exact_workload(&dir);
    let schedule = dir.join("selected.schedule");
    let explored = run(
        "explore",
        &path,
        false,
        &[
            "--exact",
            "--max-runs",
            "1",
            "--seed",
            "23",
            "--schedule-out",
            schedule.to_str().unwrap(),
        ],
    );
    assert!(!explored.status.success(), "the search remains incomplete");
    let source: Value = serde_json::from_slice(&explored.stdout).unwrap();
    assert_eq!(source["seed"], 23);
    assert_eq!(source["termination"], "run_limit");
    assert_eq!(source["runs"][0]["complete_receipt"], true);
    let original_bytes = fs::read(&schedule).expect("complete run survives a partial search");
    let replay = successful_json(&run(
        "replay",
        &path,
        false,
        &["--schedule", schedule.to_str().unwrap()],
    ));
    assert_eq!(replay["schema"], "scenario-schedule-replay-v1");
    assert_eq!(replay["passed"], true);
    assert_eq!(replay["seed"], 23, "the YAML's seed is 17");
    assert_eq!(replay["schedule_hash"], source["runs"][0]["schedule_hash"]);
    assert_eq!(replay["steps"], source["runs"][0]["steps"]);
    assert_eq!(replay["dispatches"], source["runs"][0]["dispatches"]);

    let overwrite = run(
        "explore",
        &path,
        false,
        &["--exact", "--schedule-out", schedule.to_str().unwrap()],
    );
    assert!(!overwrite.status.success());
    assert!(String::from_utf8_lossy(&overwrite.stderr).contains("already exists"));
    assert_eq!(fs::read(&schedule).unwrap(), original_bytes);

    let changed = fs::read_to_string(&path)
        .unwrap()
        .replace("messages: 1", "messages: 2");
    let changed_path = write(&dir, "changed.yaml", &changed);
    let mismatch = run(
        "replay",
        &changed_path,
        false,
        &["--schedule", schedule.to_str().unwrap()],
    );
    assert!(!mismatch.status.success());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("workload identity mismatch"));
    assert!(mismatch.stdout.is_empty(), "no replay verdict exists on rejection");

    for limit in ["--max-dispatches", "--max-steps"] {
        let bounded = run(
            "replay",
            &path,
            false,
            &["--schedule", schedule.to_str().unwrap(), limit, "0"],
        );
        assert!(!bounded.status.success());
        assert!(bounded.stdout.is_empty(), "limited replay cannot report success");
    }
    let missing_mode = run("explore", &path, false, &["--schedule-out", "unused"]);
    assert!(!missing_mode.status.success());
    let missing_schedule = run("replay", &path, false, &["--max-steps", "1"]);
    assert!(!missing_schedule.status.success());
}

/// Runs the scenario and the commands that the guide shows for `--exact`.
#[test]
fn the_exact_scenario_of_the_guide_has_no_schedule_left_and_replays_its_first_one() {
    let guide = Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/adoption/getting_started.md");
    let guide = fs::read_to_string(guide).expect("read the guide");
    let (_, section) = guide
        .split_once("### Run every schedule of a small scenario\n")
        .expect("the guide has the section");
    let (section, _) = section
        .split_once("\n## ")
        .expect("another section follows");
    let (_, yaml) = section.split_once("```yaml\n").expect("a scenario");
    let (yaml, _) = yaml.split_once("```").expect("the scenario ends");
    let dir = directory("guide_exact");
    write(&dir, "two-senders.yaml", yaml);

    let mut reports = Vec::new();
    for command in section
        .lines()
        .filter(|line| line.starts_with("frankenlab "))
    {
        let arguments: Vec<_> = command.split_whitespace().skip(1).collect();
        let output = frankenlab(&dir, &arguments);
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        println!("{command}\n{text}");
        assert!(
            output.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        reports.push(text);
    }
    assert_eq!(reports.len(), 2, "one search and one replay");

    let shown: Vec<_> = section
        .lines()
        .skip_while(|line| !line.starts_with("Exact schedule exploration:"))
        .take_while(|line| *line != "...")
        .filter(|line| !line.contains('<'))
        .collect();
    assert_eq!(shown.len(), 3, "{shown:?}");
    for line in shown.into_iter().chain(["Pending prefixes: 0"]) {
        let printed = reports[0].lines().any(|printed| printed == line);
        assert!(printed, "the search does not print `{line}`");
    }
}

#[test]
fn exact_cli_saved_failure_is_executed_again_and_returns_a_fresh_failed_verdict() {
    let dir = directory("portable_failure");
    let path = write(
        &dir,
        "failure.yaml",
        "id: portable-failure\nlab: {worker_count: 1}\nchaos: {preset: off}\nparticipants:\n  - name: owner\n    role: supervisor\n    properties: {max_restarts: 0}\n  - name: child\n    role: worker\n    properties: {fail_times: 1}\n",
    );
    let schedule = dir.join("failure.schedule");
    let explored = run(
        "explore",
        &path,
        false,
        &["--exact", "--schedule-out", schedule.to_str().unwrap()],
    );
    assert!(!explored.status.success());
    let source: Value = serde_json::from_slice(&explored.stdout).unwrap();
    assert_eq!(source["scenario_failed"], 1);
    assert_eq!(source["runs"][0]["complete_receipt"], true);
    assert!(schedule.is_file(), "a failing complete execution is portable");
    let output = run(
        "replay",
        &path,
        false,
        &["--schedule", schedule.to_str().unwrap()],
    );
    assert!(!output.status.success(), "successful reproduction is still a failure");
    let replay: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(replay["passed"], false);
    assert_eq!(replay["lab"]["quiescent"], true);
    assert!(replay["steps"].as_u64().unwrap() > 0);
    assert_eq!(replay["schedule_hash"], source["runs"][0]["schedule_hash"]);
    assert_eq!(
        replay["lab"]["invariants"],
        source["runs"][0]["invariant_violations"]
    );
    assert_ne!(replay["lab"]["invariants"].as_array().unwrap().len(), 0);
    assert!(String::from_utf8_lossy(&output.stderr).contains("reproduced a scenario failure"));
}

#[test]
fn exact_cli_rejects_corrupt_oversized_and_incomplete_schedule_artifacts() {
    let dir = directory("portable_limits");
    let path = exact_workload(&dir);
    let schedule = dir.join("complete.schedule");
    let explored = run(
        "explore",
        &path,
        false,
        &[
            "--exact",
            "--max-runs",
            "1",
            "--schedule-out",
            schedule.to_str().unwrap(),
        ],
    );
    let source: Value = serde_json::from_slice(&explored.stdout).unwrap();
    assert_eq!(source["runs"][0]["complete_receipt"], true);
    let mut corrupt = fs::read(&schedule).unwrap();
    *corrupt.last_mut().unwrap() ^= 1;
    let corrupt_path = dir.join("corrupt.schedule");
    fs::write(&corrupt_path, corrupt).unwrap();
    let rejected = run(
        "replay",
        &path,
        false,
        &["--schedule", corrupt_path.to_str().unwrap()],
    );
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("checksum mismatch"));
    assert_eq!(String::from_utf8_lossy(&rejected.stdout), "");
    let too_large = run(
        "replay",
        &path,
        false,
        &[
            "--schedule",
            schedule.to_str().unwrap(),
            "--schedule-max-bytes",
            "32",
        ],
    );
    assert!(!too_large.status.success());
    assert!(String::from_utf8_lossy(&too_large.stderr).contains("byte limit"));
    let too_small = dir.join("too_small.schedule");
    let output_limited = run(
        "explore",
        &path,
        false,
        &[
            "--exact",
            "--max-runs",
            "1",
            "--schedule-out",
            too_small.to_str().unwrap(),
            "--schedule-max-bytes",
            "32",
        ],
    );
    assert!(!output_limited.status.success());
    assert!(String::from_utf8_lossy(&output_limited.stderr).contains("byte limit"));
    assert!(!too_small.exists(), "admission precedes output creation");

    let incomplete = dir.join("incomplete.schedule");
    let checkpoint = dir.join("remaining.checkpoint");
    let bounded = run(
        "explore",
        &path,
        false,
        &[
            "--exact",
            "--max-steps",
            "1",
            "--schedule-out",
            incomplete.to_str().unwrap(),
            "--checkpoint-out",
            checkpoint.to_str().unwrap(),
        ],
    );
    assert!(!bounded.status.success());
    let report: Value = serde_json::from_slice(&bounded.stdout).unwrap();
    assert_eq!(report["runs"][0]["complete_receipt"], false);
    assert!(String::from_utf8_lossy(&bounded.stderr).contains("No complete schedule receipt"));
    assert!(!incomplete.exists());
    assert!(checkpoint.is_file(), "the resumable frontier is still preserved");
}

#[test]
fn inherited_workload_runs_replays_explores_and_tests_cancellation() {
    let dir = directory("workflow");
    workload(&dir);
    let path = write(
        &dir,
        "root.yaml",
        "id: include-workflow\ninclude: [{path: workload.yaml}]\nlab: {seed: 23}\n",
    );

    let validated = successful_json(&run("validate", &path, true, &[]));
    assert_eq!(validated["valid"], true);
    assert_eq!(validated["scenario_id"], "include-workflow");

    let executed = successful_json(&run("run", &path, true, &[]));
    assert_eq!(executed["passed"], true);
    assert_eq!(executed["workload_ran"], true);
    assert_eq!(executed["seed"], 23);
    assert!(executed["steps"].as_u64().unwrap() > 0);

    let replayed = successful_json(&run("replay", &path, true, &[]));
    assert_eq!(replayed["deterministic"], true);
    assert_eq!(
        replayed["event_hash"],
        executed["certificate"]["event_hash"]
    );
    assert_eq!(
        replayed["schedule_hash"],
        executed["certificate"]["schedule_hash"]
    );

    let explored = successful_json(&run(
        "explore",
        &path,
        true,
        &["--seeds", "2", "--start-seed", "23"],
    ));
    assert_eq!(explored["seeds_explored"], 2);
    assert_eq!(explored["failed"], 0);

    let cancelled = successful_json(&run("cancel", &path, true, &[]));
    assert_eq!(cancelled["passed"], true);
    assert!(cancelled["attempted_trials"].as_u64().unwrap() > 1);
    assert_eq!(cancelled["remaining_trials"], 0);
    assert_eq!(cancelled["baseline"]["scenario_id"], "include-workflow");
}

#[test]
fn default_commands_keep_single_document_behavior_and_expansion_is_explicit() {
    let dir = directory("opt_in");
    let path = write(
        &dir,
        "root.yaml",
        "id: single-file\ninclude: [{path: missing.yaml}]\n",
    );
    assert_eq!(
        successful_json(&run("validate", &path, false, &[]))["valid"],
        true
    );
    assert_eq!(
        successful_json(&run("run", &path, false, &[]))["workload_ran"],
        false
    );
    let expanded = run("validate", &path, true, &[]);
    assert!(!expanded.status.success());
    assert!(String::from_utf8_lossy(&expanded.stderr).contains("missing.yaml"));

    write(
        &dir,
        "root.yaml",
        "id: strings\nmetadata: {revision: 123}\n",
    );
    assert_eq!(
        successful_json(&run("validate", &path, false, &[]))["valid"],
        true
    );
    let expanded = run("validate", &path, true, &[]);
    assert!(!expanded.status.success());
    let error = String::from_utf8_lossy(&expanded.stderr);
    assert!(error.contains("root.yaml"), "{error}");
    assert!(error.contains("quote"), "{error}");
}

#[test]
fn minimizing_a_composed_failure_emits_a_standalone_reproducer() {
    let dir = directory("minimize");
    workload(&dir);
    let path = write(
        &dir,
        "root.yaml",
        "id: include-minimize\ninclude: [{path: workload.yaml}]\nlab: {max_steps: 1}\n",
    );
    let report = successful_json(&run("minimize", &path, true, &["--max-replays", "8"]));
    assert_eq!(report["outcome"]["verified_still_failing"], true);
    assert_eq!(
        report["minimized_scenario"]["include"],
        serde_json::json!([])
    );
    assert_eq!(
        report["minimized_scenario"]["participants"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(report["minimized_scenario"]["lab"]["seed"], 17);

    write(
        &dir,
        "workload.yaml",
        "invalid: [changed after minimization\n",
    );
    let scenario: Scenario = serde_json::from_value(report["minimized_scenario"].clone())
        .expect("standalone typed scenario");
    let replay = ScenarioRunner::run(&scenario).expect("execute standalone minimum");
    assert!(
        !replay.passed(),
        "minimum must still reproduce the bounded-step failure"
    );
}

#[test]
fn resolved_cli_enforces_byte_limits_without_changing_legacy_input_policy() {
    let dir = directory("bytes");
    let mut source = String::from("id: large-comment\n#");
    source.push_str(&"x".repeat(1024 * 1024));
    source.push('\n');
    let path = write(&dir, "root.yaml", &source);
    assert_eq!(
        successful_json(&run("validate", &path, false, &[]))["valid"],
        true
    );
    let output = run("validate", &path, true, &[]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("max_file_bytes"));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one journey: each command uses the files of those before it"
)]
fn minimized_schedule_round_trips_real_failure_across_fresh_cli_processes() {
    let dir = directory("schedule_shrinking");
    let path = write(
        &dir,
        "failure.yaml",
        "id: shrink-cli\nlab: {worker_count: 1}\nchaos: {preset: off}\noracles: [quiescence]\nparticipants:\n  - name: sender\n    role: sender\n    properties: {messages: 1}\n  - name: receiver\n    role: receiver\n    properties: {capacity: 1}\n  - name: owner\n    role: supervisor\n    properties: {max_restarts: 0}\n  - name: child\n    role: worker\n    properties: {fail_times: 1}\n",
    );
    let mut found = None;
    // Find a source with a redundant pending receiver poll. The first exact run
    // selects the first enabled task whatever the seed is, so walk through the
    // branches of one exploration, without naming the branch. Every command
    // runs in a separate process and resumes where the one before it stopped.
    let mut resume: Option<PathBuf> = None;
    for branch in 1..=16 {
        let schedule = dir.join(format!("source-{branch}.schedule"));
        let reproducer = dir.join(format!("reduced-{branch}.reproducer"));
        let checkpoint = dir.join(format!("frontier-{branch}.checkpoint"));
        let mut arguments = vec![
            "--exact",
            "--max-runs",
            "1",
            "--schedule-out",
            schedule.to_str().unwrap(),
            "--checkpoint-out",
            checkpoint.to_str().unwrap(),
        ];
        if let Some(previous) = &resume {
            arguments.extend(["--resume", previous.to_str().unwrap()]);
        }
        let explored = run("explore", &path, false, &arguments);
        assert!(!explored.status.success(), "the real restart budget must fail");
        let source: Value = serde_json::from_slice(&explored.stdout).unwrap();
        assert_eq!(source["progress"]["runs"], branch);
        assert_eq!(
            source["scenario_failed"], branch,
            "every branch exhausts the budget"
        );
        assert_eq!(source["runs"].as_array().unwrap().len(), 1);
        assert_eq!(source["runs"][0]["complete_receipt"], true);
        resume = Some(checkpoint);
        let minimized = successful_json(&run("minimize", &path, false, &[
            "--schedule", schedule.to_str().unwrap(),
            "--reproducer-out", reproducer.to_str().unwrap(),
            "--max-replays", "256", "--timeout", "1024",
        ]));
        assert_eq!(minimized["verified_still_failing"], true);
        assert_eq!(minimized["confirmations"], 2);
        if minimized["removed_dispatches"].as_u64().unwrap() > 0 {
            found = Some((schedule, reproducer, source, minimized));
            break;
        }
    }
    let (schedule, reproducer, source, minimized) =
        found.expect("one of the first branches must have a removable real channel poll");
    let source_bytes = fs::read(&schedule).unwrap();
    let recipe_bytes = fs::read(&reproducer).unwrap();
    assert_eq!(minimized["schema"], "scenario-schedule-minimization-v1");
    assert!(minimized["attempts"].as_u64().unwrap() <= 256);
    assert!(minimized["charged_work"].as_u64().unwrap() <= 256 * 1024);

    let replayed = run("replay", &path, false, &[
        "--reproducer", reproducer.to_str().unwrap(),
    ]);
    assert!(!replayed.status.success(), "reproduction remains a failing test");
    let replay: Value = serde_json::from_slice(&replayed.stdout).unwrap();
    assert_eq!(replay["schema"], "scenario-schedule-reproducer-replay-v1");
    assert_eq!(replay["verified_still_failing"], true);
    assert_eq!(replay["passed"], false);
    assert_eq!(replay["failure_key"], minimized["failure_key"]);
    assert_eq!(replay["retained_source_indices"], minimized["retained_source_indices"]);
    assert_eq!(replay["source"]["schedule_hash"], source["runs"][0]["schedule_hash"]);
    assert_eq!(replay["lab"]["invariants"], replay["source"]["lab"]["invariants"]);
    assert_ne!(replay["lab"]["invariants"].as_array().unwrap().len(), 0);
    assert_eq!(replay["lab"]["quiescent"], true);
    assert!(String::from_utf8_lossy(&replayed.stderr).contains("reproduced a scenario failure"));

    let again = dir.join("deterministic.reproducer");
    let repeated = successful_json(&run("minimize", &path, false, &[
        "--schedule", schedule.to_str().unwrap(),
        "--reproducer-out", again.to_str().unwrap(),
        "--max-replays", "256", "--timeout", "1024",
    ]));
    assert_eq!(fs::read(&again).unwrap(), recipe_bytes);
    assert_eq!(repeated["attempts"], minimized["attempts"]);
    assert_eq!(repeated["charged_work"], minimized["charged_work"]);
    assert_eq!(fs::read(&schedule).unwrap(), source_bytes);

    let unchanged = dir.join("bounded.reproducer");
    let bounded = successful_json(&run("minimize", &path, false, &[
        "--schedule", schedule.to_str().unwrap(),
        "--reproducer-out", unchanged.to_str().unwrap(),
        "--max-replays", "3", "--timeout", "1024",
    ]));
    assert_eq!(bounded["stop"], "attempt_limit");
    assert_eq!(bounded["attempts"], 3);
    assert_eq!(bounded["removed_dispatches"], 0);
    assert_eq!(bounded["verified_still_failing"], true);

    let overwrite = run("minimize", &path, false, &[
        "--schedule", schedule.to_str().unwrap(),
        "--reproducer-out", reproducer.to_str().unwrap(),
    ]);
    assert!(!overwrite.status.success());
    assert!(String::from_utf8_lossy(&overwrite.stderr).contains("already exists"));
    assert_eq!(fs::read(&reproducer).unwrap(), recipe_bytes);

    let changed = write(&dir, "changed.yaml", &fs::read_to_string(&path).unwrap().replace("messages: 1", "messages: 2"));
    let mismatch = run("replay", &changed, false, &["--reproducer", reproducer.to_str().unwrap()]);
    assert!(!mismatch.status.success());
    assert_eq!(String::from_utf8_lossy(&mismatch.stdout), "");
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("workload identity mismatch"));

    for args in [
        vec!["--reproducer", reproducer.to_str().unwrap(), "--max-steps", "0"],
        vec!["--reproducer", reproducer.to_str().unwrap(), "--schedule-max-bytes", "1"],
        vec!["--reproducer", reproducer.to_str().unwrap(), "--schedule", schedule.to_str().unwrap()],
    ] {
        let refused = run("replay", &path, false, &args);
        assert!(!refused.status.success());
        assert!(refused.stdout.is_empty(), "rejected input must not print a verified result");
    }
    let corrupt_path = dir.join("corrupt.reproducer");
    let mut corrupt = recipe_bytes;
    corrupt[60] ^= 1;
    fs::write(&corrupt_path, corrupt).unwrap();
    let refused = run("replay", &path, false, &["--reproducer", corrupt_path.to_str().unwrap()]);
    assert!(!refused.status.success());
    assert_eq!(String::from_utf8_lossy(&refused.stdout), "");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("checksum"));
}

#[test]
fn schedule_minimization_refuses_passing_sources_and_unbounded_mode() {
    let dir = directory("shrink_admission");
    let path = write(
        &dir,
        "passing.yaml",
        "id: passing-receiver\nlab: {worker_count: 1}\nchaos: {preset: off}\nparticipants:\n  - name: receiver\n    role: receiver\n",
    );
    let schedule = dir.join("passing.schedule");
    successful_json(&run("explore", &path, false, &[
        "--exact", "--schedule-out", schedule.to_str().unwrap(),
    ]));
    for extra in [vec![], vec!["--max-replays", "0"], vec!["--max-total-work", "1"]] {
        let output = dir.join(format!("refused-{}.reproducer", extra.join("-")));
        let mut arguments = vec![
            "--schedule", schedule.to_str().unwrap(),
            "--reproducer-out", output.to_str().unwrap(),
        ];
        arguments.extend(extra);
        let refused = run("minimize", &path, false, &arguments);
        assert!(!refused.status.success());
        assert_eq!(String::from_utf8_lossy(&refused.stdout), "");
        assert!(!output.exists(), "an unverified result must not create an artifact");
    }
    assert!(!run("minimize", &path, false, &["--schedule", schedule.to_str().unwrap()]).status.success());
    assert!(!run("minimize", &path, false, &["--reproducer-out", "unused"]).status.success());
}

/// The clocks of two grantors jump ahead, so each leases to its second holder
/// too early. The other faults have no effect.
const TWO_FAILURES: &str = "\
id: two-failures
lab: {seed: 42, worker_count: 1, max_steps: 100000}
chaos: {preset: off}
participants:
  - {name: g, role: lease-grantor}
  - {name: k, role: lease-grantor}
  - {name: g1, role: lease-holder, properties: {margin_ms: 0}}
  - {name: k1, role: lease-holder, properties: {margin_ms: 0}}
  - {name: g2, role: lease-holder, properties: {start_ms: 5, renew_ms: 30}}
  - {name: k2, role: lease-holder, properties: {start_ms: 5, renew_ms: 30}}
faults:
  - {at_ms: 10, action: disk_pressure, args: {path: target/a, bytes: 1024}}
  - {at_ms: 20, action: clock_skew, args: {host: g, skew_ms: 70}}
  - {at_ms: 25, action: clock_skew, args: {host: k, skew_ms: 75}}
  - {at_ms: 30, action: disk_pressure, args: {path: target/b, bytes: 1024}}
";

fn frankenlab(folder: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_frankenlab"))
        .current_dir(folder)
        .args(arguments)
        .output()
        .expect("run FrankenLab")
}

fn printed_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "no JSON report ({error}): stderr={}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

/// Packages the scenario and returns the path of the package.
fn packaged(scenario: &Path, out: &Path, arguments: &[&str]) -> PathBuf {
    let mut all = vec!["--out", out.to_str().unwrap()];
    all.extend(arguments);
    let report = successful_json(&run("package", scenario, false, &all));
    PathBuf::from(report["package"].as_str().unwrap())
}

fn rewrite_json(path: &Path, change: impl FnOnce(&mut Value)) {
    let mut value: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    change(&mut value);
    fs::write(path, value.to_string()).unwrap();
}

#[test]
fn minimizing_keeps_both_failures() {
    let dir = directory("both_failures");
    let path = write(&dir, "two.yaml", TWO_FAILURES);
    let report = successful_json(&run("minimize", &path, false, &[]));
    let outcome = &report["outcome"];
    assert_eq!(
        outcome["minimized_fault_indices"],
        serde_json::json!([1, 2])
    );
    assert_eq!(outcome["verified_still_failing"], true);
    assert_eq!(outcome["confirmations"], 2);
    assert_eq!(outcome["seed"], 42);
    let signature = outcome["failure_signature"].as_array().unwrap();
    assert_eq!(signature.len(), 2, "{signature:?}");
    for candidate in outcome["candidates"].as_array().unwrap() {
        let kept = candidate["fault_indices"].as_array().unwrap();
        let both = kept.contains(&Value::from(1)) && kept.contains(&Value::from(2));
        assert_eq!(candidate["same_failure"], both, "{candidate}");
    }
}

#[test]
fn saved_minimum_fails_on_its_own() {
    let dir = directory("saved_minimum");
    let path = write(&dir, "two.yaml", TWO_FAILURES);
    let small = dir.join("small.json");
    let report = successful_json(&run(
        "minimize",
        &path,
        false,
        &["--scenario-out", small.to_str().unwrap()],
    ));
    let signature = report["outcome"]["failure_signature"].as_array().unwrap();
    let saved: Value = serde_json::from_slice(&fs::read(&small).unwrap()).unwrap();
    assert_eq!(saved, report["minimized_scenario"]);
    let alone = run("run", &small, false, &[]);
    assert!(!alone.status.success());
    let text = frankenlab(&dir, &["run", "small.json"]);
    let names: Vec<_> = signature
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    let failure = format!("Failure: fail:{}", names.join(" | "));
    assert!(
        String::from_utf8_lossy(&text.stdout).contains(&failure),
        "{failure}"
    );

    // An existing file is never overwritten.
    let before = fs::read(&small).unwrap();
    let again = run(
        "minimize",
        &path,
        false,
        &["--scenario-out", small.to_str().unwrap()],
    );
    assert!(!again.status.success());
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));
    assert_eq!(fs::read(&small).unwrap(), before);
}

#[test]
fn packaged_failure_is_replayed_and_minimized_in_another_process() {
    let dir = directory("package_fails");
    let path = write(&dir, "two.yaml", TWO_FAILURES);
    let package = packaged(&path, &dir.join("out"), &[]);
    // The package holds its own copy.
    write(&dir, "two.yaml", "invalid: [changed after packaging\n");

    let written: Value = serde_json::from_slice(&fs::read(&package).unwrap()).unwrap();
    let small = dir.join("small.json");
    let report = successful_json(&run(
        "minimize",
        &package,
        false,
        &["--scenario-out", small.to_str().unwrap()],
    ));
    assert_eq!(report["result"], "verified_still_failing");
    assert_eq!(report["verification"]["verified_still_failing"], true);
    assert_eq!(
        report["recorded_failure_signature"],
        written["failure_signature"]
    );
    let replay = &report["replay"];
    assert_eq!(replay["minimized_surface"], "faults");
    assert_eq!(replay["failure_signature"], written["failure_signature"]);
    assert_eq!(replay["minimized_fault_indices"], serde_json::json!([1, 2]));
    assert_eq!(replay["confirmations"], 2);
    assert_eq!(report["sources"][0]["found"], "scenario");
    // Same binary: no feature is missing, and none is dropped.
    assert_eq!(report["missing_feature_flags"], serde_json::json!([]));
    let repro = &report["outcome"]["repro"];
    assert_eq!(repro["removed_feature_flags"], serde_json::json!([]));
    assert_eq!(
        repro["retained_feature_flags"],
        written["determinism"]["feature_flags"]
    );
    assert!(!run("run", &small, false, &[]).status.success());

    // Neither the package nor its copy is ever overwritten.
    let source = write(&dir, "again.yaml", TWO_FAILURES);
    let out = dir.join("out");
    let again = run("package", &source, false, &["--out", out.to_str().unwrap()]);
    assert!(!again.status.success());
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));
}

#[test]
fn package_with_another_failure_or_none_is_not_reproduced() {
    let dir = directory("package_other");
    let path = write(&dir, "two.yaml", TWO_FAILURES);

    let other = packaged(&path, &dir.join("other"), &[]);
    rewrite_json(&other, |package| {
        package["failure_signature"] = serde_json::json!(["obligation_leak"]);
    });
    let output = run("minimize", &other, false, &[]);
    assert!(!output.status.success());
    let report = printed_json(&output);
    assert_eq!(report["result"], "not_reproduced");
    assert_eq!(report["verification"]["verified_still_failing"], false);
    assert_eq!(report["replay"], Value::Null);
    let detail = report["detail"].as_str().unwrap();
    assert!(detail.contains("fail:obligation_leak"), "{detail}");
    assert!(detail.contains("double_holder"), "{detail}");

    // Without its faults the scenario passes, as after a repair.
    let repaired = packaged(&path, &dir.join("repaired"), &[]);
    let faults = TWO_FAILURES.find("faults:").unwrap();
    let source = write(
        &dir.join("repaired"),
        "scenario.yaml",
        &TWO_FAILURES[..faults],
    );
    let changed = run("minimize", &repaired, false, &[]);
    let report = printed_json(&changed);
    assert_eq!(report["result"], "evidence_retained_not_executed");
    let found = report["sources"][0]["found"].as_str().unwrap();
    assert!(found.contains("differs from content_hash"), "{found}");

    rewrite_json(&repaired, |package| {
        let bytes = fs::read(&source).unwrap();
        package["sources"][0]["content_hash"] =
            Value::from(asupersync::trace::incident_content_hash(&bytes));
    });
    let output = run("minimize", &repaired, false, &[]);
    assert!(!output.status.success());
    let report = printed_json(&output);
    assert_eq!(report["result"], "not_reproduced");
    let detail = report["detail"].as_str().unwrap();
    assert!(detail.contains("the replay gives pass"), "{detail}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("not reproduced"));
}

#[test]
fn package_without_a_record_or_with_unknown_features_says_so() {
    let dir = directory("package_unrecorded");
    let path = write(&dir, "two.yaml", TWO_FAILURES);
    let package = packaged(&path, &dir.join("out"), &["--seed", "7"]);
    rewrite_json(&package, |package| {
        package.as_object_mut().unwrap().remove("failure_signature");
        package["determinism"]["feature_flags"] =
            serde_json::json!(["test-internals", "no-such-feature"]);
    });
    let report = successful_json(&run("minimize", &package, false, &[]));
    assert_eq!(report["result"], "verified_still_failing");
    assert_eq!(report["recorded_failure_signature"], Value::Null);
    assert!(
        report["detail"]
            .as_str()
            .unwrap()
            .contains("records no failure")
    );
    // The recorded seed counts, not the one in the file.
    assert_eq!(report["replay"]["seed"], 7);
    assert_eq!(report["minimized_scenario"]["lab"]["seed"], 7);
    assert_eq!(
        report["missing_feature_flags"],
        serde_json::json!(["no-such-feature"])
    );
    // Both are kept; the report sorts them.
    assert_eq!(
        report["outcome"]["repro"]["retained_feature_flags"],
        serde_json::json!(["no-such-feature", "test-internals"])
    );

    // A used-up budget keeps every fault, and the failure stays verified.
    let bounded = successful_json(&run("minimize", &package, false, &["--max-replays", "1"]));
    assert_eq!(bounded["result"], "verified_still_failing");
    assert_eq!(bounded["replay"]["removed_fault_count"], 0);
    assert_eq!(bounded["replay"]["budget_exhausted"], true);
    assert_eq!(bounded["verification"]["budget_exhausted"], true);
}

#[test]
fn packaged_schedule_is_shrunk_and_replayed_in_other_processes() {
    let dir = directory("package_schedule");
    let path = write(
        &dir,
        "failure.yaml",
        "id: package-schedule\nlab: {worker_count: 1}\nchaos: {preset: off}\noracles: [quiescence]\nparticipants:\n  - name: owner\n    role: supervisor\n    properties: {max_restarts: 0}\n  - name: child\n    role: worker\n    properties: {fail_times: 1}\n",
    );
    let schedule = dir.join("source.schedule");
    let schedule = schedule.to_str().unwrap();
    let explored = run(
        "explore",
        &path,
        false,
        &[
            "--exact",
            "--seed",
            "3",
            "--max-runs",
            "1",
            "--schedule-out",
            schedule,
        ],
    );
    assert!(
        !explored.status.success(),
        "the real restart budget must fail"
    );

    let package = packaged(&path, &dir.join("out"), &["--schedule", schedule]);
    let recipe = dir.join("small.reproducer");
    let report = successful_json(&run(
        "minimize",
        &package,
        false,
        &[
            "--reproducer-out",
            recipe.to_str().unwrap(),
            "--max-replays",
            "64",
            "--timeout",
            "1024",
        ],
    ));
    assert_eq!(report["result"], "verified_still_failing");
    assert_eq!(report["replay"]["minimized_surface"], "schedule");
    assert_eq!(report["replay"]["confirmations"], 2);
    assert_eq!(report["replay"]["seed"], 3);
    assert_eq!(
        report["replay"]["failure_signature"],
        report["recorded_failure_signature"]
    );

    let copy = dir.join("out/scenario.yaml");
    let replayed = run(
        "replay",
        &copy,
        false,
        &["--reproducer", recipe.to_str().unwrap()],
    );
    assert!(
        !replayed.status.success(),
        "reproduction remains a failing test"
    );
    assert_eq!(printed_json(&replayed)["verified_still_failing"], true);
}

#[test]
fn package_needs_a_run_that_fails() {
    let dir = directory("package_passes");
    let path = write(
        &dir,
        "passing.yaml",
        "id: passing\nlab: {worker_count: 1}\nchaos: {preset: off}\nparticipants:\n  - name: receiver\n    role: receiver\n",
    );
    let out = dir.join("out");
    let refused = run("package", &path, false, &["--out", out.to_str().unwrap()]);
    assert!(!refused.status.success());
    assert_eq!(String::from_utf8_lossy(&refused.stdout), "");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("a package needs a run that fails"));
    assert!(!out.exists(), "a refused input leaves nothing behind");
}

#[test]
fn imported_package_without_its_program_is_not_verified() {
    let dir = directory("package_imported");
    let evidence = write(&dir, "pack.json", "{}");
    let hash = |byte: &str| format!("sha256:{}", byte.repeat(32));
    let bundle: IncidentBundle = serde_json::from_value(serde_json::json!({
        "schema_version": 1,
        "bundle_id": "imported",
        "sources": [
            {"source_id": "pack", "kind": "crash_pack", "artifact_path": "pack.json",
             "content_hash": hash("aa"), "content_bytes": 2, "redaction_status": "not_required"},
            {"source_id": "log", "kind": "trace_log", "artifact_path": "log.json",
             "content_hash": hash("bb"), "content_bytes": 2, "redaction_status": "not_required"},
        ],
        "command": {"program": "cargo", "args": ["test"], "env": [], "working_dir": "."},
        "determinism": {"seed": 1, "config_hash": hash("cc"), "feature_flags": ["cli"],
                        "target_triple": "x86_64-unknown-linux-gnu"},
        "privacy": {"classification": "internal", "redaction_status": "not_required",
                    "redaction_policy_id": "none"},
        "provenance": {"capture_id": "imported", "origin": "test", "reporter": "test"},
    }))
    .expect("valid bundle");
    let package = bundle.import_replay_package().package.expect("imported");
    let path = write(&dir, "package.json", &package.to_json().unwrap());

    let output = run("minimize", &path, false, &[]);
    assert!(!output.status.success(), "nothing was replayed");
    let report = printed_json(&output);
    assert_eq!(report["verification"]["verified_still_failing"], false);
    assert_eq!(report["outcome"]["verdict"], "inconclusive");
    assert_eq!(fs::read(&evidence).unwrap(), b"{}");
}

#[test]
fn packaged_crashpack_prints_its_command_and_starts_no_process() {
    let dir = directory("package_crashpack");
    let pack = serde_json::json!({
        "manifest": {
            "schema_version": 1,
            "config": {"seed": 42, "config_hash": 7, "worker_count": 4},
            "fingerprint": 4660,
            "event_count": 3,
            "created_at": 0,
        },
        "oracle_violations": ["obligation_leak"],
        "replay": {"program": "sh", "args": ["-c", "touch started"], "command_line": "unused"},
    });
    let path = write(&dir, "pack.json", &pack.to_string());
    let package = packaged(&path, &dir.join("out"), &[]);

    let package = package.to_str().unwrap();
    let output = frankenlab(&dir, &["minimize", package, "--json"]);
    assert!(!output.status.success());
    let report = printed_json(&output);
    assert_eq!(report["result"], "evidence_retained_not_executed");
    assert_eq!(report["verification"]["verified_still_failing"], false);
    assert_eq!(report["command"], "sh -c 'touch started'");

    let text = frankenlab(&dir, &["minimize", package]);
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("evidence retained, not executed"), "{text}");
    assert!(text.contains("(not run): sh -c 'touch started'"), "{text}");
    for folder in [dir.clone(), dir.join("out")] {
        assert!(!folder.join("started").exists(), "the command must not run");
    }
}

#[test]
fn demo_runs_every_scenario_and_fails_for_an_unexpected_result() {
    let passing = "lab: {worker_count: 1}\nchaos: {preset: off}\nparticipants:\n  - name: receiver\n    role: receiver\n";
    let root = directory("demo");
    let dir = root.join("scenarios");
    fs::create_dir(&dir).unwrap();
    write(&dir, "a_passes.yaml", &format!("id: a\n{passing}"));
    write(&dir, "b_fails.yaml", TWO_FAILURES);
    write(&dir, "c_passes.yaml", &format!("id: c\n{passing}"));
    let demo = || frankenlab(&root, &["demo", "run"]);

    let output = demo();
    let text = String::from_utf8_lossy(&output.stdout);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{text}");
    for name in ["a_passes", "b_fails", "c_passes"] {
        assert!(text.contains(&format!("--- {name} ---")), "{name}: {text}");
    }
    assert!(error.contains("1 of 3 scenarios"), "{error}");
    assert!(error.contains("b_fails"), "{error}");
    assert!(
        !error.contains("a_passes") && !error.contains("c_passes"),
        "{error}"
    );

    // The printed line is what the file needs.
    let (_, line) = text
        .split_once("metadata: ")
        .expect("the found value is printed");
    let line = line.lines().next().unwrap();
    write(
        &dir,
        "b_fails.yaml",
        &format!("{TWO_FAILURES}metadata: {line}\n"),
    );
    let output = demo();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );

    // One of the two failures is not enough.
    let first = line.split(" | ").next().unwrap();
    write(
        &dir,
        "b_fails.yaml",
        &format!("{TWO_FAILURES}metadata: {first}\"}}\n"),
    );
    assert!(!demo().status.success());

    // A scenario that no longer fails is as unexpected as a new failure.
    write(
        &dir,
        "b_fails.yaml",
        &format!("id: b\nmetadata: {line}\n{passing}"),
    );
    let output = demo();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("found pass"));

    // The shipped scenarios are all expected to pass, and do.
    let shipped = frankenlab(Path::new(env!("CARGO_MANIFEST_DIR")), &["demo", "run"]);
    assert!(
        shipped.status.success(),
        "{}",
        String::from_utf8_lossy(&shipped.stderr)
    );
}

#[test]
fn demo_without_a_scenario_does_not_succeed() {
    let root = directory("demo_empty");
    fs::create_dir(root.join("scenarios")).unwrap();
    for stage in ["run", "explore", "all"] {
        let output = frankenlab(&root, &["demo", stage]);
        assert!(!output.status.success(), "{stage}");
    }
}
