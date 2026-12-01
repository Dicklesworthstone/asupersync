//! Exercises explicit include composition through the compiled FrankenLab CLI.

use asupersync::lab::scenario::Scenario;
use asupersync::lab::scenario_runner::ScenarioRunner;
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
    assert!(
        !report["runs"][0]["invariant_violations"]
            .as_array()
            .unwrap()
            .is_empty()
    );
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
    assert!(!replay["lab"]["invariants"].as_array().unwrap().is_empty());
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
    assert!(rejected.stdout.is_empty());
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
fn minimized_schedule_round_trips_real_failure_across_fresh_cli_processes() {
    let dir = directory("schedule_shrinking");
    let path = write(
        &dir,
        "failure.yaml",
        "id: shrink-cli\nlab: {worker_count: 1}\nchaos: {preset: off}\noracles: [quiescence]\nparticipants:\n  - name: sender\n    role: sender\n    properties: {messages: 1}\n  - name: receiver\n    role: receiver\n    properties: {capacity: 1}\n  - name: owner\n    role: supervisor\n    properties: {max_restarts: 0}\n  - name: child\n    role: worker\n    properties: {fail_times: 1}\n",
    );
    let mut found = None;
    // Find a source with a redundant pending receiver poll without fixing the
    // test to one RNG mapping. Every command runs in a separate process.
    for seed in 1..=64 {
        let seed_text = seed.to_string();
        let schedule = dir.join(format!("source-{seed}.schedule"));
        let reproducer = dir.join(format!("reduced-{seed}.reproducer"));
        let explored = run("explore", &path, false, &[
            "--exact", "--seed", &seed_text, "--max-runs", "1",
            "--schedule-out", schedule.to_str().unwrap(),
        ]);
        assert!(!explored.status.success(), "the real restart budget must fail");
        let source: Value = serde_json::from_slice(&explored.stdout).unwrap();
        assert_eq!(source["runs"][0]["complete_receipt"], true);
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
        found.expect("bounded seed sweep must find a removable real channel poll");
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
    assert!(!replay["lab"]["invariants"].as_array().unwrap().is_empty());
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
    assert!(mismatch.stdout.is_empty());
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
    assert!(refused.stdout.is_empty());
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
        assert!(refused.stdout.is_empty());
        assert!(!output.exists(), "an unverified result must not create an artifact");
    }
    assert!(!run("minimize", &path, false, &["--schedule", schedule.to_str().unwrap()]).status.success());
    assert!(!run("minimize", &path, false, &["--reproducer-out", "unused"]).status.success());
}
