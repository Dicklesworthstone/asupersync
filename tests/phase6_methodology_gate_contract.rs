#![allow(missing_docs)]

use serde_json::Value as JsonValue;
use serde_yaml::Value as YamlValue;
use std::path::{Path, PathBuf};

#[path = "../benches/phase6_gate.rs"]
mod phase6_gate;

const README_PATH: &str = "README.md";
const WORKFLOW_PATH: &str = ".github/workflows/methodology-gates.yml";
const CONTRACT_PATH: &str = "artifacts/phase6_methodology_gate_enforcement_contract_v1.json";
const METHODOLOGY_BENCH_PATH: &str = "benches/methodology_baselines.rs";
const PHASE6_GATE_PATH: &str = "benches/phase6_gate.rs";
const GOLDEN_BENCH_PATH: &str = "benches/golden_output.rs";
const GOLDEN_REGISTRY_PATH: &str = "benches/golden_registry.rs";
const CARGO_TOML_PATH: &str = "Cargo.toml";

fn repo_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn read_repo_file(relative: &str) -> String {
    std::fs::read_to_string(repo_path(relative))
        .unwrap_or_else(|err| panic!("read {relative}: {err}"))
}

fn contract() -> JsonValue {
    serde_json::from_str(&read_repo_file(CONTRACT_PATH))
        .expect("parse phase6 methodology gate contract")
}

fn nonempty_string<'a>(value: &'a JsonValue, key: &str) -> &'a str {
    let item = value
        .get(key)
        .and_then(JsonValue::as_str)
        .unwrap_or_else(|| panic!("{key} must be a string"));
    assert!(!item.trim().is_empty(), "{key} must be nonempty");
    item
}

fn string_array(value: &JsonValue, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(JsonValue::as_array)
        .unwrap_or_else(|| panic!("{key} must be an array"))
        .iter()
        .map(|item| {
            item.as_str()
                .unwrap_or_else(|| panic!("{key} entries must be strings"))
                .to_string()
        })
        .collect()
}

fn local_gate<'a>(contract: &'a JsonValue, gate_id: &str) -> &'a JsonValue {
    contract
        .get("direct_main_local_gates")
        .and_then(JsonValue::as_array)
        .expect("direct_main_local_gates array")
        .iter()
        .find(|gate| gate.get("gate_id").and_then(JsonValue::as_str) == Some(gate_id))
        .unwrap_or_else(|| panic!("missing direct-main gate {gate_id}"))
}

fn cargo_bench_stanza<'a>(cargo_toml: &'a str, bench_name: &str) -> &'a str {
    let marker = format!("name = \"{bench_name}\"");
    let start = cargo_toml
        .find(&marker)
        .unwrap_or_else(|| panic!("Cargo.toml must declare bench {bench_name}"));
    let tail = &cargo_toml[start..];
    let end = tail.find("\n[[").unwrap_or(tail.len());
    &tail[..end]
}

#[test]
fn phase6_contract_records_main_only_enforcement_split() {
    let contract = contract();
    assert_eq!(
        contract.get("contract_version").and_then(JsonValue::as_str),
        Some("phase6-methodology-gate-enforcement-contract-v1")
    );
    assert_eq!(
        contract.get("bead_id").and_then(JsonValue::as_str),
        Some("asupersync-rckg8s")
    );

    let workflow = contract
        .get("repository_workflow")
        .expect("repository_workflow object");
    assert_eq!(
        workflow.get("branch_model").and_then(JsonValue::as_str),
        Some("main_only")
    );
    assert_eq!(
        workflow
            .get("normal_agent_landing")
            .and_then(JsonValue::as_str),
        Some("direct_main_commit")
    );
    assert_eq!(
        workflow
            .get("pull_requests_required_for_agents")
            .and_then(JsonValue::as_bool),
        Some(false)
    );

    let signoff = contract.get("final_signoff").expect("final_signoff object");
    assert_eq!(
        signoff.get("pr_only").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        signoff.get("push_enforced").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        signoff.get("local_enforced").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        signoff.get("release_only").and_then(JsonValue::as_bool),
        Some(false)
    );
}

#[test]
fn local_gate_commands_are_rch_backed_and_scoped() {
    let contract = contract();
    let gates = contract
        .get("direct_main_local_gates")
        .and_then(JsonValue::as_array)
        .expect("direct_main_local_gates array");
    assert_eq!(gates.len(), 5, "expected five direct-main local gates");

    for gate in gates {
        let gate_id = nonempty_string(gate, "gate_id");
        let command = nonempty_string(gate, "rch_command");
        assert!(
            command.starts_with("rch exec -- ")
                || command.starts_with("RCH_REQUIRE_REMOTE=1 rch exec -- ")
                || command
                    .starts_with("RCH_BUILD_TIMEOUT_SEC=5400 RCH_REQUIRE_REMOTE=1 rch exec -- "),
            "{gate_id}: command must be rch-backed: {command}"
        );
        assert!(
            !command.starts_with("rch exec -- cargo "),
            "{gate_id}: cargo command must declare env before cargo: {command}"
        );

        if command.contains(" cargo ") {
            assert!(
                command.contains("CARGO_TARGET_DIR="),
                "{gate_id}: cargo command must use an explicit target dir: {command}"
            );
        }

        if command.contains(" cargo bench ")
            || command.contains(" cargo test ")
            || command.contains(" cargo flamegraph ")
        {
            assert!(
                command.contains("-p asupersync") || command.contains("--package asupersync"),
                "{gate_id}: cargo command must stay scoped to the asupersync crate: {command}"
            );
        }

        let artifacts = gate
            .get("artifact_locations")
            .and_then(JsonValue::as_array)
            .unwrap_or_else(|| panic!("{gate_id}: artifact_locations must be an array"));
        assert!(
            !artifacts.is_empty(),
            "{gate_id}: must name at least one artifact location"
        );
        assert!(
            artifacts.iter().all(|item| item
                .as_str()
                .is_some_and(|path| path.starts_with("artifacts/")
                    || path.starts_with("target/")
                    || path.starts_with("tests/"))),
            "{gate_id}: artifact locations must stay in repo artifact/test surfaces"
        );
    }
}

#[test]
fn direct_main_benchmark_commands_and_comparator_are_executable_and_fail_closed() {
    let contract = contract();
    assert_eq!(
        contract.get("repair_bead_id").and_then(JsonValue::as_str),
        Some("asupersync-phase6-direct-main-benchmark-gate-drift-3kn86z")
    );

    let baseline = local_gate(&contract, "baseline-benchmarks");
    let baseline_command = nonempty_string(baseline, "rch_command");
    for required in [
        "RCH_REQUIRE_REMOTE=1 rch exec --",
        "RCH_BUILD_TIMEOUT_SEC=5400",
        "CARGO_TARGET_DIR=",
        "ASUPERSYNC_PHASE6_BASELINE=artifacts/baseline.json",
        "ASUPERSYNC_PHASE6_MAX_REGRESSION_PCT=5",
        "cargo bench -p asupersync --bench methodology_baselines",
        "--features test-internals,criterion-benches",
    ] {
        assert!(
            baseline_command.contains(required),
            "baseline command must contain {required:?}: {baseline_command}"
        );
    }

    let comparison = baseline
        .get("comparison_contract")
        .expect("baseline comparison_contract");
    assert_eq!(
        nonempty_string(comparison, "runner"),
        "benches/methodology_baselines.rs post-benchmark gate"
    );
    assert_eq!(
        nonempty_string(comparison, "tracked_baseline"),
        "artifacts/baseline.json"
    );
    assert_eq!(
        nonempty_string(comparison, "candidate_metric"),
        "median.point_estimate"
    );
    assert_eq!(nonempty_string(comparison, "tracked_metric"), "p50_ns");
    assert_eq!(
        comparison
            .get("max_regression_pct")
            .and_then(JsonValue::as_u64),
        Some(5)
    );
    assert_eq!(
        nonempty_string(comparison, "threshold_semantics"),
        "fail_when_strictly_greater"
    );
    // br-asupersync-87h3es: the comparator's fail limit is
    // max(p50 * 1.05, ci95_upper * 1.02, p50 + 0.6ns). Ambient same-host
    // noise exceeds 5% on few-ns rows (and quick-mode CIs can collapse to
    // [p50, p50], encoding no volatility), so the recorded ci95 envelope
    // plus an absolute sub-ns floor form the per-row noise allowance; the
    // artifact must document it so the README/workflow story and the live
    // comparator cannot drift apart silently.
    let noise_floor = nonempty_string(comparison, "ci95_noise_floor");
    assert!(
        noise_floor.contains("max(p50_ns * 1.05, ci95_upper_ns * 1.02, p50_ns + 0.6ns)"),
        "ci95_noise_floor must pin the envelope formula, got {noise_floor:?}"
    );
    assert!(
        noise_floor.contains("fail closed"),
        "ci95_noise_floor must state malformed bounds fail closed, got {noise_floor:?}"
    );
    assert_eq!(
        nonempty_string(comparison, "missing_tracked_candidate_row"),
        "fail_closed"
    );
    assert_eq!(
        nonempty_string(comparison, "duplicate_or_invalid_row"),
        "fail_closed"
    );
    assert_eq!(
        nonempty_string(comparison, "untracked_candidate_row"),
        "ignore_until_tracked"
    );
    assert_eq!(
        comparison
            .get("no_local_fallback")
            .and_then(JsonValue::as_bool),
        Some(true)
    );

    for gate_id in ["golden-checksums-bench", "flamegraph"] {
        let command = nonempty_string(local_gate(&contract, gate_id), "rch_command");
        assert!(
            command.contains("RCH_REQUIRE_REMOTE=1 rch exec -- "),
            "{gate_id} must require remote RCH execution"
        );
        assert!(
            command.contains("--features test-internals,criterion-benches"),
            "{gate_id} must enable every Cargo-required benchmark feature"
        );
    }

    let golden_test_command = nonempty_string(
        local_gate(&contract, "golden-checksums-test"),
        "rch_command",
    );
    assert!(
        golden_test_command.contains("cargo test -j 4 "),
        "golden-checksums-test must fit the pinned-nightly RCH worker capacity"
    );
    assert!(
        golden_test_command.contains("RCH_REQUIRE_REMOTE=1 rch exec -- "),
        "golden-checksums-test must require remote RCH execution"
    );

    let cargo_toml = read_repo_file(CARGO_TOML_PATH);
    for bench_name in ["methodology_baselines", "golden_output"] {
        let stanza = cargo_bench_stanza(&cargo_toml, bench_name);
        assert!(
            stanza.contains("required-features = [\"test-internals\", \"criterion-benches\"]"),
            "{bench_name} must retain the feature requirements checked by direct-main commands"
        );
    }

    // The comparator was extracted from the methodology_baselines binary
    // into the shared benches/phase6_gate.rs module (bt4y5f.1); the gate
    // pins moved with it. This block was red at pristine HEAD from the
    // extraction until br-asupersync-87h3es re-pointed it (stale
    // source-text pin, same class as the 6t47fx audit-pin sweep).
    let gate = read_repo_file(PHASE6_GATE_PATH);
    for required in [
        "PHASE6_BASELINE_ENV",
        "PHASE6_THRESHOLD_ENV",
        "criterion_home()",
        "operation.replacen('/', \"_\", 1)",
        "baseline.baselines",
        "new/estimates.json",
        // br-asupersync-87h3es: the fail decision compares the candidate
        // against the per-row limit max(p50*1.05, ci95_upper*1.02,
        // p50+0.6ns) instead of the bare relative delta.
        "candidate_p50_ns > limit_ns",
        "fn row_limit_ns",
        "PHASE6_CI95_HEADROOM: f64 = 1.02",
        "PHASE6_ABSOLUTE_NOISE_FLOOR_NS: f64 = 0.6",
    ] {
        assert!(
            gate.contains(required),
            "Phase 6 gate module must preserve {required:?}"
        );
    }
    let runner = read_repo_file(METHODOLOGY_BENCH_PATH);
    for required in [
        "mod phase6_gate;",
        "config = phase6_gate::phase6_criterion();",
        "run_phase6_p50_gate(\"methodology/\")",
        "std::process::exit(2)",
    ] {
        assert!(
            runner.contains(required),
            "Phase 6 baseline runner must preserve {required:?}"
        );
    }

    let readme = read_repo_file(README_PATH);
    for gate_id in [
        "baseline-benchmarks",
        "golden-checksums-bench",
        "golden-checksums-test",
        "flamegraph",
    ] {
        let command = nonempty_string(local_gate(&contract, gate_id), "rch_command");
        assert!(
            readme.contains(command),
            "README must publish the checked {gate_id} command verbatim"
        );
    }
}

#[test]
fn golden_registry_and_reviewed_update_flow_fail_closed() {
    let contract = contract();
    assert_eq!(
        contract
            .get("golden_registry_repair_bead_id")
            .and_then(JsonValue::as_str),
        Some("asupersync-golden-registry-fail-closed-provenance-xzv2c4")
    );

    let gate = local_gate(&contract, "golden-checksums-bench");
    let normal = gate
        .get("normal_mode_contract")
        .expect("golden normal_mode_contract");
    assert_eq!(
        normal
            .get("tracked_registry_required")
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        normal.get("scenario_set").and_then(JsonValue::as_str),
        Some("exact")
    );
    for field in [
        "duplicate_scenario",
        "missing_scenario",
        "extra_scenario",
        "generate_sentinel",
        "malformed_hash_or_provenance",
    ] {
        assert_eq!(
            normal.get(field).and_then(JsonValue::as_str),
            Some("fail_closed"),
            "{field} must fail closed"
        );
    }

    let update = gate
        .get("reviewed_update_contract")
        .expect("golden reviewed_update_contract");
    let update_command = nonempty_string(update, "rch_command");
    for required in [
        "RCH_BUILD_TIMEOUT_SEC=5400 RCH_REQUIRE_REMOTE=1 rch exec",
        "--base HEAD --clean-overlay --no-overlay",
        "-- env GOLDEN_UPDATE=1 GOLDEN_REVIEWED_GIT_SHA=$(git rev-parse HEAD)",
        "CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_asupersync_phase6_golden_update",
        "cargo bench -p asupersync --bench golden_output",
        "--features test-internals,criterion-benches",
    ] {
        assert!(
            update_command.contains(required),
            "reviewed update command must contain {required:?}: {update_command}"
        );
    }
    for boolean in [
        "requires_clean_tracked_tree",
        "requires_reviewed_sha_equal_to_head",
        "candidate_contains_only_fresh_exact_scenario_set",
        "promotion_requires_separate_reviewed_commit",
    ] {
        assert_eq!(
            update.get(boolean).and_then(JsonValue::as_bool),
            Some(true),
            "{boolean} must be true"
        );
    }
    assert_eq!(
        update
            .get("tracked_registry_mutated_by_benchmark")
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(nonempty_string(update, "write_mode"), "atomic_candidate");
    assert_eq!(
        nonempty_string(update, "candidate_location"),
        "${TMPDIR:-/tmp}/rch_target_asupersync_phase6_golden_update/criterion/golden-update/golden_checksums.json"
    );

    let registry = read_repo_file(GOLDEN_REGISTRY_PATH);
    for required in [
        "const GOLDEN_SCENARIOS: [&str; 14]",
        "load_golden_registry_from_path",
        "duplicate golden checksum scenario",
        "git_sha: String",
        "generated_at: String",
        "build_update_candidate",
    ] {
        assert!(
            registry.contains(required),
            "golden registry must preserve fail-closed anchor {required:?}"
        );
    }

    let cargo_toml = read_repo_file(CARGO_TOML_PATH);
    assert!(
        cargo_toml.contains("autobenches = false"),
        "bench support modules must not be auto-discovered as standalone bench targets"
    );

    let bench = read_repo_file(GOLDEN_BENCH_PATH);
    for required in [
        "mod golden_registry;",
        "GOLDEN_REVIEWED_GIT_SHA",
        "write_json_atomically",
        "finalize_golden_run",
    ] {
        assert!(
            bench.contains(required),
            "golden bench must preserve fail-closed anchor {required:?}"
        );
    }
    for forbidden in [
        "fn inline_registry()",
        "expected == \"GENERATE\"",
        "std::fs::write(GOLDEN_CHECKSUMS_PATH",
    ] {
        assert!(
            !bench.contains(forbidden) && !registry.contains(forbidden),
            "golden bench/registry must not restore stale behavior {forbidden:?}"
        );
    }

    let readme = read_repo_file(README_PATH);
    assert!(
        readme.contains("-- env GOLDEN_UPDATE=1 GOLDEN_REVIEWED_GIT_SHA=${GOLDEN_REVIEWED_SHA}"),
        "README must place reviewed update controls inside the remote environment"
    );
    assert!(
        readme.contains("criterion/golden-update/golden_checksums.json"),
        "README must name the retrieved candidate"
    );
}

#[test]
fn flamegraph_gate_records_pressure_control_attribution() {
    let contract = contract();
    let gates = contract
        .get("direct_main_local_gates")
        .and_then(JsonValue::as_array)
        .expect("direct_main_local_gates array");
    let flamegraph = gates
        .iter()
        .find(|gate| gate.get("gate_id").and_then(JsonValue::as_str) == Some("flamegraph"))
        .expect("flamegraph gate");
    let attribution = flamegraph
        .get("pressure_control_attribution")
        .expect("flamegraph pressure_control_attribution object");

    assert_eq!(
        nonempty_string(attribution, "contract"),
        "artifacts/runtime_pressure_control_evidence_contract_v1.json"
    );
    assert_eq!(
        nonempty_string(attribution, "contract_test"),
        "tests/runtime_pressure_control_evidence_contract.rs"
    );
    assert_eq!(
        nonempty_string(attribution, "operator_runbook"),
        "docs/runtime_pressure_triage_runbook.md"
    );
    assert_eq!(
        nonempty_string(attribution, "signal"),
        "scheduler_tail_pressure"
    );
    assert_eq!(
        nonempty_string(attribution, "lab_scenario_family"),
        "cpu_lane_pressure"
    );
    assert_eq!(
        nonempty_string(attribution, "benchmark_surface"),
        "methodology_baselines"
    );
    assert_eq!(
        string_array(attribution, "benchmark_rows"),
        vec![
            "methodology/task_spawn/inject_ready_global_queue".to_string(),
            "methodology/task_spawn/local_queue_push".to_string(),
            "methodology/task_spawn/local_queue_spawn_batch/1000".to_string(),
        ]
    );
    let non_claim = nonempty_string(attribution, "non_claim").to_ascii_lowercase();
    for required in ["does not prove", "throughput", "performance improvement"] {
        assert!(
            non_claim.contains(required),
            "flamegraph pressure attribution must preserve non-claim phrase {required:?}"
        );
    }
}

#[test]
fn workflow_parses_and_is_explicitly_pr_only() {
    let workflow_text = read_repo_file(WORKFLOW_PATH);
    let workflow: YamlValue =
        serde_yaml::from_str(&workflow_text).expect("methodology workflow must parse as YAML");
    let mapping = workflow
        .as_mapping()
        .expect("methodology workflow must be a YAML mapping");

    let on_key = YamlValue::String("on".to_string());
    let on = mapping
        .get(&on_key)
        .expect("workflow must declare triggers");
    let on_mapping = on.as_mapping().expect("workflow on: must be a mapping");
    assert!(
        on_mapping.contains_key(YamlValue::String("pull_request".to_string())),
        "methodology workflow must keep its PR trigger explicit"
    );
    assert!(
        !on_mapping.contains_key(YamlValue::String("push".to_string())),
        "contract currently records no push-on-main enforcement"
    );

    assert!(
        workflow_text.contains("${{ github.event.pull_request.number }}"),
        "PR artifact names must remain visibly PR-number based"
    );

    let jobs = mapping
        .get(YamlValue::String("jobs".to_string()))
        .and_then(YamlValue::as_mapping)
        .expect("workflow must contain jobs mapping");
    for required_job in [
        "baseline-gate",
        "flamegraph-gate",
        "golden-checksum-gate",
        "proof-note-gate",
        "summary",
    ] {
        assert!(
            jobs.contains_key(YamlValue::String(required_job.to_string())),
            "workflow must contain job {required_job}"
        );
    }
}

#[test]
fn readme_describes_direct_main_lane_and_no_longer_claims_pr_only_enforcement() {
    let readme = read_repo_file(README_PATH);
    for required in [
        "direct commits on `main`",
        "Direct-main agent lane",
        "PR/release-review lane",
        "artifacts/phase6_methodology_gate_enforcement_contract_v1.json",
        "tests/phase6_methodology_gate_contract.rs",
        "rch exec -- env CARGO_INCREMENTAL=0",
        "Push-on-main GitHub enforcement is not currently enabled",
    ] {
        assert!(
            readme.contains(required),
            "README Phase 6 policy gates section must contain `{required}`"
        );
    }

    for stale in [
        "The methodology bar is enforced at PR review time",
        "runs on every pull request targeting `main`. There are no advisory-only gates",
        "All four gates are **live today** on `pull_request` events targeting `main`",
        "before opening the PR",
    ] {
        assert!(
            !readme.contains(stale),
            "README must not preserve stale PR-only claim `{stale}`"
        );
    }
}

const HOST_FAMILY_MPSC_OPERATIONS: [&str; 9] = [
    "methodology/channel/mpsc_create_cap16",
    "methodology/channel/mpsc_create_cap256",
    "methodology/channel/mpsc_sender_clone",
    "methodology/channel/mpsc_throughput/10",
    "methodology/channel/mpsc_throughput/100",
    "methodology/channel/mpsc_throughput/1000",
    "methodology/channel/mpsc_try_send_recv/1",
    "methodology/channel/mpsc_try_send_recv/16",
    "methodology/channel/mpsc_try_send_recv/256",
];

fn host_family_rows(current_p50_ns: f64, reverse: bool) -> Vec<JsonValue> {
    let hostname = std::process::Command::new("hostname")
        .output()
        .expect("resolve the real fixture host");
    assert!(hostname.status.success());
    let hostname = String::from_utf8(hostname.stdout).expect("UTF-8 hostname");
    let environment = format!("host:{}", hostname.trim());
    let other_environment = format!("{environment}-other-fixture-host");
    let other_p50_ns = if current_p50_ns == 100.0 {
        1000.0
    } else {
        100.0
    };
    // A passing control prevents an omitted MPSC family from being caught
    // only by the unrelated all-hosts-mismatched guard.
    let mut rows = vec![serde_json::json!({
        "operation": "methodology/control/present",
        "environment": environment,
        "p50_ns": 100.0,
    })];
    for operation in HOST_FAMILY_MPSC_OPERATIONS {
        rows.push(serde_json::json!({
            "operation": operation,
            "environment": environment,
            "p50_ns": current_p50_ns,
        }));
        rows.push(serde_json::json!({
            "operation": operation,
            "environment": other_environment,
            "p50_ns": other_p50_ns,
        }));
    }
    if reverse {
        rows.reverse();
    }
    rows
}

fn run_host_family_fixture(rows: Vec<JsonValue>, omit_first_estimate: bool) -> (bool, String) {
    run_host_family_fixture_with_stale(rows, omit_first_estimate, false, &[])
}

fn run_host_family_fixture_with(
    rows: Vec<JsonValue>,
    environment: &[(&str, &str)],
) -> (bool, String) {
    run_host_family_fixture_with_stale(rows, false, false, environment)
}

fn write_fixture_estimates(home: &Path, omit_first_estimate: bool, omit_control: bool) {
    for (operation, candidate) in std::iter::once(("methodology/control/present", 100.0))
        .filter(|_| !omit_control)
        .chain(
            HOST_FAMILY_MPSC_OPERATIONS
                .iter()
                .enumerate()
                .filter(|(index, _)| !omit_first_estimate || *index != 0)
                .map(|(_, operation)| (*operation, 110.0)),
        )
    {
        let estimates_dir = home.join(operation.replacen('/', "_", 1)).join("new");
        std::fs::create_dir_all(&estimates_dir).expect("create fixture estimate directory");
        std::fs::write(
            estimates_dir.join("estimates.json"),
            serde_json::to_vec(&serde_json::json!({
                "median": {"point_estimate": candidate},
            }))
            .expect("encode fixture estimate"),
        )
        .expect("write fixture estimate");
    }
}

fn run_host_family_fixture_with_stale(
    rows: Vec<JsonValue>,
    omit_first_estimate: bool,
    stale_control: bool,
    environment: &[(&str, &str)],
) -> (bool, String) {
    // Keep the synthetic input and subprocess receipts for inspection. This
    // exercises the real comparator, without timing a benchmark or changing
    // process-global environment variables in a parallel test runner.
    let fixture_root = tempfile::Builder::new()
        .prefix("asupersync-phase6-family-")
        .tempdir()
        .expect("create host-family fixture")
        .keep();
    let baseline_path = fixture_root.join("baseline.json");
    std::fs::write(
        &baseline_path,
        serde_json::to_vec(&serde_json::json!({
            "schema_version": "1.0.0",
            "baselines": rows,
        }))
        .expect("encode fixture baseline"),
    )
    .expect("write fixture baseline");
    let criterion_home = fixture_root.join("criterion");
    // Populate the historical fixed output path before either invocation.
    // Those files must never substitute for the current process's output.
    write_fixture_estimates(&criterion_home, omit_first_estimate, false);
    let mut command = std::process::Command::new(std::env::current_exe().expect("test executable"));
    command
        .args(["--exact", "phase6_gate_fixture_child", "--nocapture"])
        .env("ASUPERSYNC_PHASE6_FIXTURE_CHILD", "1")
        .env(
            "ASUPERSYNC_PHASE6_FIXTURE_OMIT_FIRST",
            omit_first_estimate.to_string(),
        )
        .env("ASUPERSYNC_PHASE6_FIXTURE_OMIT_CONTROL", "false")
        .env("ASUPERSYNC_PHASE6_BASELINE", &baseline_path)
        .env("ASUPERSYNC_PHASE6_MAX_REGRESSION_PCT", "5")
        .env("CRITERION_HOME", &criterion_home)
        .envs(environment.iter().copied());
    if stale_control {
        let priming = command
            .output()
            .expect("prime a previous passing invocation");
        std::fs::write(fixture_root.join("priming-stdout.log"), &priming.stdout)
            .expect("retain priming stdout");
        std::fs::write(fixture_root.join("priming-stderr.log"), &priming.stderr)
            .expect("retain priming stderr");
        assert!(
            priming.status.success(),
            "a fully measured control must pass: {}",
            String::from_utf8_lossy(&priming.stderr)
        );
        command.env("ASUPERSYNC_PHASE6_FIXTURE_OMIT_CONTROL", "true");
    }
    let output = command
        .output()
        .expect("run real comparator in a child process");
    std::fs::write(fixture_root.join("stdout.log"), &output.stdout).expect("retain stdout");
    std::fs::write(fixture_root.join("stderr.log"), &output.stderr).expect("retain stderr");
    eprintln!(
        "Phase 6 host-family fixture retained: {}",
        fixture_root.display()
    );
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    (output.status.success(), text)
}

#[test]
fn phase6_gate_fixture_child() {
    if std::env::var_os("ASUPERSYNC_PHASE6_FIXTURE_CHILD").is_none() {
        return;
    }
    let _criterion = phase6_gate::phase6_criterion();
    let home = phase6_gate::current_measurement_directory().expect("fresh measurement directory");
    write_fixture_estimates(
        home,
        std::env::var("ASUPERSYNC_PHASE6_FIXTURE_OMIT_FIRST").as_deref() == Ok("true"),
        std::env::var("ASUPERSYNC_PHASE6_FIXTURE_OMIT_CONTROL").as_deref() == Ok("true"),
    );
    // Ends as the benchmark program does.
    if let Err(error) = phase6_gate::run_phase6_p50_gate("methodology/") {
        eprintln!("[PHASE6] baseline gate failed: {error}");
        std::process::exit(2);
    }
}

#[test]
fn phase6_host_family_compares_all_nine_mpsc_rows_in_both_orders() {
    for reverse in [false, true] {
        for current_p50_ns in [100.0, 1000.0] {
            let (passed, output) =
                run_host_family_fixture(host_family_rows(current_p50_ns, reverse), false);
            if current_p50_ns == 100.0 {
                assert!(
                    !passed,
                    "all nine current-host regressions were omitted: {output}"
                );
                assert!(
                    output.contains("p50 regressions"),
                    "wrong failure: {output}"
                );
                for operation in HOST_FAMILY_MPSC_OPERATIONS {
                    assert!(
                        output.contains(&format!("{operation}: 100.00 -> 110.00")),
                        "missing current-host regression for {operation}: {output}"
                    );
                }
            } else {
                assert!(
                    passed,
                    "the stricter sibling must not gate this host: {output}"
                );
                assert!(
                    output.contains("10 of 19 tracked rows compared"),
                    "matching rows must be compared even when sibling rows are skipped: {output}"
                );
            }
        }
    }
}

#[test]
fn phase6_host_family_requires_matching_estimates_and_unique_host_rows() {
    let (passed, output) = run_host_family_fixture(host_family_rows(1000.0, false), true);
    assert!(
        !passed,
        "a missing current-host estimate must fail: {output}"
    );
    assert!(
        output.contains("cannot read Phase 6 Criterion estimates"),
        "{output}"
    );
    assert!(
        output.contains("mpsc_create_cap16/new/estimates.json"),
        "{output}"
    );

    let mut rows = host_family_rows(1000.0, false);
    rows.push(rows[1].clone());
    let (passed, output) = run_host_family_fixture(rows, false);
    assert!(!passed, "duplicate current-host rows must fail: {output}");
    assert!(output.contains("duplicate operation"), "{output}");
    assert!(output.contains("mpsc_create_cap16"), "{output}");
}

#[test]
fn phase6_gate_rejects_stale_passing_estimates() {
    let (passed, output) =
        run_host_family_fixture_with_stale(host_family_rows(1000.0, false), false, true, &[]);
    assert!(
        !passed,
        "a prior passing estimate must not substitute for this invocation: {output}"
    );
    assert!(
        output.contains("cannot read Phase 6 Criterion estimates"),
        "{output}"
    );
    assert!(output.contains("phase6-run-"), "{output}");
    assert!(
        output.contains("methodology_control/present/new/estimates.json"),
        "{output}"
    );
}

/// The commit that recorded the rows of the fixture, and the commit under test.
#[cfg(unix)]
const RECORDED: &str = "1111111111111111111111111111111111111111";
#[cfg(unix)]
const CURRENT: &str = "2222222222222222222222222222222222222222";

/// Stands in for `rch` below the weekly suite and the workflow. The gate behind it is the real one:
/// this test program starts itself as the benchmark binary. In the paired runs a commit has one
/// speed for all rows, from the file `speeds`. The tests of the other stages are canned.
#[cfg(unix)]
const FAKE_RCH: &str = r#"#!/usr/bin/env bash
set -euo pipefail
worker=any base=none code=0
while [ "$1" != -- ]; do
  case "$1" in --worker) worker=$2 ;; --base) base=$2 ;; esac
  shift
done
shift
echo "$worker $base ${RCH_BUILD_SLOTS:--} $*" >> "$FIXTURE/calls"
if [ "$worker" = "${FIXTURE_REFUSES:-}" ]; then
  echo "[RCH] remote required; refusing local fallback (no admissible workers)"
  exit 1
fi
case "$*" in
  *ASUPERSYNC_PHASE6_BASELINE=*)
    while [ "$1" != cargo ]; do [ "$1" = env ] || export "$1"; shift; done
    export ASUPERSYNC_PHASE6_BASELINE="$FIXTURE/baseline.json" CRITERION_HOME="$FIXTURE/criterion"
    ASUPERSYNC_PHASE6_FIXTURE_CHILD=1 "$FIXTURE_PROGRAM" --exact phase6_gate_fixture_child --nocapture || code=$?
    ;;
  *"cargo bench"*)
    side=$base
    while [ "$1" != cargo ]; do
      case "$1" in
        CARGO_TARGET_DIR=*) target=${1#*=} ;;
        CARGO_PROFILE_BENCH_OPT_LEVEL=1) side=opt-level-1 ;;
      esac
      shift
    done
    ns=$(sed -n "s/^$side //p" "$FIXTURE/speeds")
    ids=${!#}
    for id in ${ids//[()^$|]/ }; do
      new="$target/criterion/${id/\//_}/new"
      mkdir -p "$new"
      echo "{\"full_id\":\"$id\"}" > "$new/benchmark.json"
      echo "{\"median\":{\"point_estimate\":$ns},\"mean\":{\"point_estimate\":$ns},\"slope\":null}" > "$new/estimates.json"
      printf '%s\n                        time:   [%s ns %s ns %s ns]\n' "$id" "$ns" "${FIXTURE_PRINTS:-$ns}" "$ns"
    done
    ;;
  *ASUPERSYNC_SCHED_E2E_SABOTAGE=*)
    echo "SABOTAGE CONTROL: one task is still alive"
    echo "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out"
    code=101
    ;;
  *) echo "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out" ;;
esac
if [ "$code" -eq 0 ]; then
  echo "[RCH] clean-overlay receipt: base=$base overlay-fingerprint=none tree=none"
  echo "[RCH] remote $worker (1.0s)"
else
  echo "[RCH] remote $worker failed (exit $code)"
fi
exit "$code"
"#;

#[cfg(unix)]
struct SuiteRun {
    exit: Option<i32>,
    summary: JsonValue,
    /// Step, outcome, and what the row says about it.
    rows: Vec<[String; 3]>,
    /// Worker, commit, slots and command of each call of `rch`.
    calls: Vec<String>,
}

#[cfg(unix)]
impl SuiteRun {
    fn row(&self, step: &str) -> (&str, &str) {
        self.rows
            .iter()
            .find(|row| row[0] == step)
            .map(|row| (row[1].as_str(), row[2].as_str()))
            .unwrap_or_else(|| panic!("no row {step:?} in {:?}", self.rows))
    }

    /// The benchmark runs that compare two commits.
    fn paired(&self) -> Vec<&str> {
        self.calls
            .iter()
            .map(String::as_str)
            .filter(|call| {
                call.contains("cargo bench") && !call.contains("ASUPERSYNC_PHASE6_BASELINE")
            })
            .collect()
    }
}

/// A home directory with the stand-in for `rch`, a registry and the speeds of the paired runs:
/// lines of `COMMIT NANOSECONDS`. Returns it with a `bash` that has it in its environment.
#[cfg(unix)]
fn fake_rch_home(
    mut baseline: Vec<JsonValue>,
    speeds: &str,
) -> (tempfile::TempDir, std::process::Command) {
    use std::os::unix::fs::PermissionsExt as _;

    let home = tempfile::tempdir().expect("home directory");
    for row in &mut baseline {
        row["git_sha"] = RECORDED.into();
    }
    let registry = serde_json::json!({"schema_version": "1.0.0", "baselines": baseline});
    let rch = home.path().join(".local/bin/rch");
    std::fs::create_dir_all(home.path().join(".local/bin")).expect("create the program folder");
    std::fs::write(home.path().join("baseline.json"), registry.to_string())
        .expect("write the registry");
    std::fs::write(home.path().join("speeds"), speeds).expect("write the speeds");
    std::fs::write(&rch, FAKE_RCH).expect("write the stand-in for rch");
    std::fs::set_permissions(&rch, std::fs::Permissions::from_mode(0o755))
        .expect("make the stand-in executable");
    let mut bash = std::process::Command::new("bash");
    bash.env("HOME", home.path())
        .env("FIXTURE", home.path())
        .env(
            "FIXTURE_PROGRAM",
            std::env::current_exe().expect("test executable"),
        );
    (home, bash)
}

/// Runs the weekly suite itself.
#[cfg(unix)]
fn run_sched_perf_suite(
    arguments: &[&str],
    baseline: Vec<JsonValue>,
    speeds: &str,
    environment: &[(&str, &str)],
) -> SuiteRun {
    let (home, mut bash) = fake_rch_home(baseline, speeds);
    let path = |name: &str| home.path().join(name);
    let output = bash
        .arg(repo_path("scripts/run_sched_perf_e2e.sh"))
        .args(arguments)
        .env_remove("E2E_OVERLAY_PATHS")
        .env_remove("SCHED_PERF_SKIP_S1")
        .env("E2E_BASE", CURRENT)
        .env("SCHED_PERF_WORKERS", "alpha beta")
        .env("SCHED_PERF_RETRY_PAUSE", "0")
        .env("SUITE_TIMEOUT", "600")
        .env("RCH_BIN", path(".local/bin/rch"))
        .env("RCH_TARGET_BASE", path("targets"))
        .env("OUT", path("out"))
        .envs(environment.iter().copied())
        .output()
        .expect("run the weekly suite");
    let read = |name: &str| std::fs::read_to_string(path(name)).unwrap_or_default();
    let rows = read("out/rows.log")
        .lines()
        .map(|line| {
            let row: JsonValue = serde_json::from_str(line.trim_start_matches("E2E_ROW "))
                .unwrap_or_else(|error| panic!("{error}: {line}"));
            let word = |key: &str| row[key].as_str().unwrap_or_default().to_owned();
            let says = ["error", "reason", "detail"].map(word).concat();
            [word("step"), word("observed_outcome"), says]
        })
        .collect();
    eprintln!("{}", String::from_utf8_lossy(&output.stderr));
    SuiteRun {
        exit: output.status.code(),
        summary: serde_json::from_str(&read("out/summary.json")).unwrap_or_default(),
        rows,
        calls: read("calls")
            .replace(&path("targets").display().to_string(), "TARGETS")
            .lines()
            .map(str::to_owned)
            .collect(),
    }
}

#[cfg(unix)]
const GATE_STEP: &str = "no row is slower than it was";

#[cfg(unix)]
#[test]
fn weekly_suite_is_green_only_after_comparisons() {
    let green = run_sched_perf_suite(&[], host_family_rows(1000.0, false), "", &[]);
    assert_eq!(green.exit, Some(0), "{:?}", green.rows);
    assert_eq!(green.summary["commit"], CURRENT);
    assert_eq!(green.summary["performance"]["comparisons"], 10);
    assert_eq!(green.row(GATE_STEP).0, "passed");
    // The command of the contract, on the first recording host, with slots that it has.
    let contract = contract();
    let command = nonempty_string(local_gate(&contract, "baseline-benchmarks"), "rch_command");
    let (_, command) = command.split_once(" rch exec -- ").expect("rch command");
    let command = command.replace("${TMPDIR:-/tmp}", "TARGETS");
    assert_eq!(green.calls[0], format!("alpha {CURRENT} 2 {command}"));

    // The first host takes no work, so the second one compares.
    let second = run_sched_perf_suite(
        &[],
        host_family_rows(1000.0, false),
        "",
        &[("FIXTURE_REFUSES", "alpha")],
    );
    assert_eq!(second.exit, Some(0), "{:?}", second.rows);
    assert_eq!(second.summary["performance"]["worker"], "beta");

    // No host of the registry: this is no result, and never a pass.
    let mut elsewhere = host_family_rows(1000.0, false);
    elsewhere.retain(|row| nonempty_string(row, "environment").ends_with("-other-fixture-host"));
    let other = run_sched_perf_suite(&[], elsewhere, "", &[]);
    assert_eq!(other.exit, Some(3), "{:?}", other.rows);
    assert_eq!(other.summary["status"], "failed");
    assert_eq!(other.summary["failure_class"], "not_run");
    let (outcome, reason) = other.row(GATE_STEP);
    assert_eq!(outcome, "not_run");
    assert!(reason.contains("alpha is not comparable"), "{reason}");
    assert!(reason.contains("beta is not comparable"), "{reason}");

    let skipped = run_sched_perf_suite(
        &[],
        host_family_rows(1000.0, false),
        "",
        &[("SCHED_PERF_SKIP_S1", "1")],
    );
    assert_eq!(skipped.exit, Some(3), "{:?}", skipped.rows);

    // A renamed benchmark leaves a row without a measurement.
    let renamed = run_sched_perf_suite(
        &[],
        host_family_rows(1000.0, false),
        "",
        &[("ASUPERSYNC_PHASE6_FIXTURE_OMIT_FIRST", "true")],
    );
    assert_eq!(renamed.exit, Some(1), "{:?}", renamed.rows);
    let (outcome, error) = renamed.row(GATE_STEP);
    assert_eq!(outcome, "failed");
    assert!(
        error.contains("cannot read Phase 6 Criterion estimates"),
        "{error}"
    );
}

#[cfg(unix)]
#[test]
fn weekly_suite_blames_the_code_only_when_the_recorded_commit_is_faster() {
    // Nine rows measure 110 against a recorded 100. The machine may have become slower.
    let machine = run_sched_perf_suite(
        &[],
        host_family_rows(100.0, false),
        &format!("{RECORDED} 110\n{CURRENT} 111\n"),
        &[],
    );
    assert_eq!(machine.exit, Some(0), "{:?}", machine.rows);
    let performance = &machine.summary["performance"];
    assert_eq!(performance["suspicions"].as_array().map(Vec::len), Some(9));
    assert_eq!(performance["paired"].as_array().map(Vec::len), Some(9));
    let runs: Vec<_> = machine
        .paired()
        .iter()
        .map(|call| call.split(' ').take(5).collect::<Vec<_>>().join(" "))
        .collect();
    let pair =
        [RECORDED, CURRENT].map(|commit| format!("alpha {commit} 2 env CARGO_INCREMENTAL=0"));
    let in_turn: Vec<_> = std::iter::repeat_n(pair, 3).flatten().collect();
    assert_eq!(runs, in_turn, "the two commits run in turn, three times");
    let folder = |call: &str| {
        let (_, rest) = call
            .split_once("CARGO_TARGET_DIR=")
            .expect("target directory");
        rest.split(' ').next().map(str::to_owned)
    };
    let calls = machine.paired();
    assert_ne!(
        folder(calls[0]),
        folder(calls[1]),
        "one build must not replace the other"
    );

    let code = run_sched_perf_suite(
        &[],
        host_family_rows(100.0, false),
        &format!("{RECORDED} 100\n{CURRENT} 110\n"),
        &[],
    );
    assert_eq!(code.exit, Some(1), "{:?}", code.rows);
    let (outcome, error) = code.row(GATE_STEP);
    assert_eq!(outcome, "failed");
    for operation in HOST_FAMILY_MPSC_OPERATIONS {
        assert!(
            error.contains(&format!("{operation} 10 % (allowed 5 %)")),
            "{error}"
        );
    }

    // Files that do not belong to the run that printed its times decide nothing.
    let stale = run_sched_perf_suite(
        &[],
        host_family_rows(100.0, false),
        &format!("{RECORDED} 100\n{CURRENT} 110\n"),
        &[("FIXTURE_PRINTS", "90")],
    );
    assert_eq!(stale.exit, Some(3), "{:?}", stale.rows);
    let (_, reason) = stale.row(GATE_STEP);
    assert!(reason.contains("are not those of this run"), "{reason}");
}

#[cfg(unix)]
#[test]
fn rehearsal_of_the_weekly_suite_finds_a_planted_row_and_a_slowed_build() {
    let rows = || host_family_rows(1000.0, false);
    let found = run_sched_perf_suite(
        &["--rehearse"],
        rows(),
        &format!("{CURRENT} 100\nopt-level-1 140\n"),
        &[],
    );
    assert_eq!(found.exit, Some(0), "{:?}", found.rows);
    let planted = "methodology/control/present";
    assert_eq!(found.row("a planted slowdown of 10 %"), ("passed", planted));
    assert_eq!(found.row("the same commit on both sides").0, "passed");
    assert_eq!(found.row("a build with opt-level 1").0, "passed");
    assert_eq!(found.row("a leaked sleeper").0, "passed");

    // A comparison that cannot see the slowed build is itself broken.
    let blind = run_sched_perf_suite(
        &["--rehearse"],
        rows(),
        &format!("{CURRENT} 100\nopt-level-1 101\n"),
        &[],
    );
    assert_eq!(blind.exit, Some(1), "{:?}", blind.rows);
    let (outcome, error) = blind.row("a build with opt-level 1");
    assert_eq!(outcome, "failed");
    assert!(error.starts_with("REHEARSAL BREACH"), "{error}");

    let mistyped = run_sched_perf_suite(&["--rehearsal"], rows(), "", &[]);
    assert_eq!(mistyped.exit, Some(2));
    assert!(mistyped.calls.is_empty(), "{:?}", mistyped.calls);
}

/// The pull-request copy of the gate compared directory names with ids, found no pair and wrote
/// "PASS: 0 benchmarks checked". Now its step runs the gate of the benchmark and ends as it ends.
#[cfg(unix)]
#[test]
fn workflow_step_ends_as_the_gate_of_the_benchmark_does() {
    let workflow: YamlValue =
        serde_yaml::from_str(&read_repo_file(WORKFLOW_PATH)).expect("parse the workflow");
    let job = &workflow["jobs"]["baseline-gate"];
    let step = job["steps"]
        .as_sequence()
        .expect("steps")
        .iter()
        .find(|step| step["id"].as_str() == Some("compare"))
        .expect("a step with the id that the job reports");
    assert_eq!(
        job["outputs"]["status"].as_str(),
        Some("${{ steps.compare.outcome }}")
    );
    let run = |baseline: Vec<JsonValue>, environment: &[(&str, &str)]| {
        let (home, mut bash) = fake_rch_home(baseline, "");
        // As GitHub runs a step that names no shell.
        let output = bash
            .args(["-e", "-c", step["run"].as_str().expect("a script")])
            .current_dir(home.path())
            .env("TMPDIR", home.path())
            .env("GITHUB_OUTPUT", home.path().join("output"))
            .env("GITHUB_STEP_SUMMARY", home.path().join("step-summary"))
            .envs(environment.iter().copied())
            .output()
            .expect("run the step");
        let read = |name: &str| std::fs::read_to_string(home.path().join(name)).unwrap_or_default();
        let calls = read("calls").replace(&home.path().display().to_string(), "${TMPDIR:-/tmp}");
        eprintln!("{}", String::from_utf8_lossy(&output.stderr));
        (output.status.success(), read("output"), calls)
    };

    let (passed, said, calls) = run(host_family_rows(1000.0, false), &[]);
    assert!(passed, "{said}");
    assert!(said.starts_with("summary<<"), "{said}");
    assert!(said.contains("10 of 19 tracked rows compared"), "{said}");
    let contract = contract();
    let command = nonempty_string(local_gate(&contract, "baseline-benchmarks"), "rch_command");
    let (_, command) = command.split_once(" rch exec -- ").expect("rch command");
    assert_eq!(calls, format!("any none - {command}\n"));

    let (passed, said, _) = run(host_family_rows(100.0, false), &[]);
    assert!(!passed, "{said}");
    for operation in HOST_FAMILY_MPSC_OPERATIONS {
        assert!(
            said.contains(&format!("{operation}: 100.00 -> 110.00")),
            "{said}"
        );
    }

    let mut elsewhere = host_family_rows(1000.0, false);
    elsewhere.retain(|row| nonempty_string(row, "environment").ends_with("-other-fixture-host"));
    let (passed, said, _) = run(elsewhere, &[]);
    assert!(!passed, "{said}");
    assert!(said.contains("environment mismatch"), "{said}");

    let (passed, said, _) = run(
        host_family_rows(1000.0, false),
        &[("FIXTURE_REFUSES", "any")],
    );
    assert!(!passed, "{said}");
    assert!(said.contains("no result"), "{said}");
}

#[test]
fn a_planted_slowdown_is_found_or_refused() {
    let gate = |plant: &str, p50_ns: f64| {
        let mut rows = host_family_rows(1000.0, false);
        rows.retain(|row| row["operation"] == "methodology/control/present");
        rows[0]["p50_ns"] = p50_ns.into();
        run_host_family_fixture_with(rows, &[("ASUPERSYNC_PHASE6_PLANT_PCT", plant)])
    };
    let (passed, output) = gate("10", 100.0);
    assert!(!passed, "{output}");
    assert!(
        output.contains("methodology/control/present: 90.91 -> 100.00"),
        "{output}"
    );
    assert!(output.contains("\"planted\":true"), "{output}");
    // A row allows at least 5 %, so 4 % can be planted nowhere.
    let (passed, output) = gate("4", 100.0);
    assert!(!passed, "{output}");
    assert!(output.contains("no slowdown planted"), "{output}");
    for nonsense in ["0", "-10", "ten", "inf"] {
        let (passed, output) = gate(nonsense, 100.0);
        assert!(!passed, "{nonsense}: {output}");
        assert!(
            output.contains("must be a percentage above 0"),
            "{nonsense}: {output}"
        );
    }
}

/// `criterion_directory` maps an id of the registry to a path. Criterion itself has to write
/// there, and `scripts/capture_baseline.sh`, which finds the files, has to report the same id.
#[test]
fn criterion_and_the_capture_script_agree_with_the_registry_about_every_id() {
    let registry: JsonValue =
        serde_json::from_str(&read_repo_file("artifacts/baseline.json")).expect("parse registry");
    let ids: std::collections::BTreeSet<String> = registry["baselines"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|row| nonempty_string(row, "operation").to_owned())
        .collect();
    assert!(ids.len() > 50, "{} ids", ids.len());
    let home = tempfile::tempdir().expect("Criterion output");
    let mut criterion = criterion::Criterion::default()
        .without_plots()
        .sample_size(10)
        .nresamples(1_001)
        .warm_up_time(std::time::Duration::from_micros(10))
        .measurement_time(std::time::Duration::from_micros(100))
        .output_directory(home.path());
    for id in &ids {
        let parts: Vec<&str> = id.splitn(4, '/').collect();
        let mut group = criterion.benchmark_group(format!("{}/{}", parts[0], parts[1]));
        match parts[2..] {
            [function] => group.bench_function(function, |b| b.iter(|| std::hint::black_box(1))),
            [function, value] => group
                .bench_function(criterion::BenchmarkId::new(function, value), |b| {
                    b.iter(|| std::hint::black_box(1))
                }),
            _ => panic!("{id} has no benchmark name"),
        };
        group.finish();
        let estimates = home
            .path()
            .join(phase6_gate::criterion_directory(id).expect("directory"))
            .join("new/estimates.json");
        assert!(
            estimates.is_file(),
            "{id}: nothing in {}",
            estimates.display()
        );
    }

    let output = std::process::Command::new("bash")
        .arg(repo_path("scripts/capture_baseline.sh"))
        .env("CRITERION_DIR", home.path())
        .env("BASELINE_TMP_PATH", home.path().join("captured.json"))
        .current_dir(home.path())
        .output()
        .expect("run capture_baseline.sh");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
    let captured: JsonValue = serde_json::from_slice(&output.stdout).expect("captured baseline");
    let captured: std::collections::BTreeSet<String> = captured["benchmarks"]
        .as_array()
        .expect("benchmarks")
        .iter()
        .map(|row| nonempty_string(row, "operation").to_owned())
        .collect();
    assert_eq!(captured, ids);
}
