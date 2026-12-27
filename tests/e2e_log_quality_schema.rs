#![allow(warnings)]
#![allow(clippy::all)]
//! E2E log quality + schema validation gates (asupersync-3narc.3.5).
//!
//! These tests ensure deterministic E2E logging contracts stay enforced in CI.
//! They validate:
//! - `e2e-suite-summary-v3` schema completeness
//! - replay metadata presence
//! - timestamp ordering/seed/artifact-path quality constraints
//! - script-level contract wiring across E2E runners/orchestrator

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Mutex, OnceLock};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn verify_matrix_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .expect("verify-matrix lock poisoned")
}

fn parse_lifecycle_path(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("Artifact lifecycle policy: "))
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(ToString::to_string)
}

fn validate_suite_summary_v3(summary: &Value) -> Vec<String> {
    let mut errors = Vec::new();

    let required_strings = [
        "schema_version",
        "suite_id",
        "scenario_id",
        "started_ts",
        "ended_ts",
        "status",
        "repro_command",
        "artifact_path",
    ];

    for field in required_strings {
        match summary.get(field) {
            Some(Value::String(value)) if !value.trim().is_empty() => {}
            Some(_) => errors.push(format!("field '{field}' must be a non-empty string")),
            None => errors.push(format!("missing required field '{field}'")),
        }
    }

    match summary.get("seed") {
        Some(Value::String(seed)) if !seed.trim().is_empty() => {}
        Some(Value::Number(_)) => {}
        Some(_) => errors.push("field 'seed' must be string or number".to_string()),
        None => errors.push("missing required field 'seed'".to_string()),
    }

    if let Some(Value::String(schema)) = summary.get("schema_version") {
        if schema != "e2e-suite-summary-v3" {
            errors.push(format!(
                "'schema_version' must be 'e2e-suite-summary-v3' (got '{schema}')"
            ));
        }
    }

    if let Some(Value::String(status)) = summary.get("status") {
        if status != "passed" && status != "failed" {
            errors.push(format!(
                "'status' must be 'passed' or 'failed' (got '{status}')"
            ));
        }
    }

    if let (Some(Value::String(started_ts)), Some(Value::String(ended_ts))) =
        (summary.get("started_ts"), summary.get("ended_ts"))
    {
        if started_ts > ended_ts {
            errors.push(format!(
                "timestamp order invalid: started_ts ({started_ts}) > ended_ts ({ended_ts})"
            ));
        }
    }

    if let Some(Value::String(repro)) = summary.get("repro_command") {
        let has_expected_tool = repro.contains("bash ")
            || repro.contains("cargo ")
            || repro.contains("rch exec --")
            || repro.contains("run_all_e2e.sh");
        if !has_expected_tool {
            errors.push("repro_command does not look executable/replayable".to_string());
        }
    }

    if let Some(Value::String(artifact_path)) = summary.get("artifact_path") {
        if !std::path::Path::new(artifact_path.as_str())
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            errors.push(format!(
                "artifact_path must end with .json (got '{artifact_path}')"
            ));
        }
        if !artifact_path.contains("summary.json") {
            errors.push(format!(
                "artifact_path should point at summary.json (got '{artifact_path}')"
            ));
        }
    }

    errors.extend(validate_optional_fields(summary));

    // If status is failed, we require non-empty failure context.
    if let Some(Value::String(status)) = summary.get("status") {
        if status == "failed" {
            match summary.get("failure_class") {
                Some(Value::String(value))
                    if !value.trim().is_empty() && value.trim() != "none" => {}
                Some(_) => errors.push(
                    "failed status requires non-empty failure_class different from 'none'"
                        .to_string(),
                ),
                None => errors.push("failed status requires failure_class".to_string()),
            }
        }
    }

    errors
}

/// The fields that bind a summary to a commit and split its scenarios into four
/// groups. A suite may leave them out; what is there has to have the right shape.
/// `validate_suite_summary_contract` in scripts/run_all_e2e.sh checks the same.
fn validate_optional_fields(summary: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    let name = |value: &Value| value.as_str().is_some_and(|text| !text.is_empty());

    if let Some(commit) = summary.get("commit") {
        let hash = commit.as_str().is_some_and(|text| {
            text.len() == 40 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        });
        if !hash {
            errors.push(format!("commit must be a full hash (got {commit})"));
        }
    }
    for field in ["overlay_paths", "failed_scenarios"] {
        if let Some(list) = summary.get(field) {
            if !list.as_array().is_some_and(|list| list.iter().all(name)) {
                errors.push(format!("{field} must be a list of names"));
            }
        }
    }
    for (field, keys) in [
        ("expected_red", ["scenario_id", "bead_id", "expected_text"]),
        ("not_run", ["scenario_id", "reason", "waits_for"]),
    ] {
        if let Some(list) = summary.get(field) {
            let complete = |entry: &Value| keys.iter().all(|key| name(&entry[*key]));
            if !list
                .as_array()
                .is_some_and(|list| list.iter().all(complete))
            {
                errors.push(format!("each entry of {field} needs {}", keys.join(", ")));
            }
        }
    }

    let count = |field: &str| summary.get(field).map(Value::as_u64);
    for field in ["scenarios_selected", "scenarios_passed", "scenarios_failed"] {
        if count(field) == Some(None) {
            errors.push(format!("{field} must be a count"));
        }
    }
    let listed = |field: &str| summary[field].as_array().map_or(0, Vec::len) as u64;
    let number = |field: &str| count(field).flatten().unwrap_or(0);
    if count("scenarios_selected").is_some()
        && number("scenarios_selected")
            != number("scenarios_passed")
                + number("scenarios_failed")
                + listed("expected_red")
                + listed("not_run")
    {
        errors.push("scenarios_selected must be the sum of the four groups".to_string());
    }
    if summary.get("failed_scenarios").is_some()
        && count("scenarios_failed").is_some()
        && number("scenarios_failed") != listed("failed_scenarios")
    {
        errors.push("scenarios_failed must count failed_scenarios".to_string());
    }
    errors
}

fn has_summary_schema_contract(script: &str) -> bool {
    script.contains("\"schema_version\": \"e2e-suite-summary-v3\"")
        || (script.contains("--arg schema_version \"e2e-suite-summary-v3\"")
            && (script.contains("schema_version: $schema_version")
                || script.contains("\"schema_version\": $schema_version")))
}

fn has_summary_field_contract(script: &str, field: &str) -> bool {
    let quoted = format!("\"{field}\":");
    let unquoted = format!("{field}: ${field}");
    let arg = format!("--arg {field} ");
    let argjson = format!("--argjson {field} ");
    script.contains(&quoted)
        || script.contains(&unquoted)
        || script.contains(&arg)
        || script.contains(&argjson)
}

#[test]
fn suite_summary_v3_accepts_valid_payload() {
    let payload: Value = serde_json::from_str(
        r#"{
            "schema_version": "e2e-suite-summary-v3",
            "suite_id": "scheduler_e2e",
            "scenario_id": "E2E-SUITE-SCHEDULER-WAKEUP",
            "seed": "0xDEADBEEF",
            "started_ts": "2026-02-19T03:00:00Z",
            "ended_ts": "2026-02-19T03:00:30Z",
            "status": "passed",
            "failure_class": "none",
            "repro_command": "RCH_BIN=rch bash scripts/test_scheduler_wakeup_e2e.sh",
            "artifact_path": "target/e2e-results/scheduler/artifacts_20260219_030000/summary.json"
        }"#,
    )
    .expect("valid summary JSON");

    let errors = validate_suite_summary_v3(&payload);
    assert!(
        errors.is_empty(),
        "unexpected validation errors: {errors:?}"
    );
}

#[test]
fn suite_summary_v3_checks_the_optional_fields_that_are_there() {
    let good = serde_json::json!({
        "schema_version": "e2e-suite-summary-v3",
        "suite_id": "http_e2e",
        "scenario_id": "E2E-SUITE-HTTP",
        "seed": "0xDEADBEEF",
        "started_ts": "2026-12-23T03:00:00Z",
        "ended_ts": "2026-12-23T03:00:30Z",
        "status": "failed",
        "failure_class": "test_or_pattern_failure",
        "repro_command": "bash scripts/test_http_e2e.sh",
        "artifact_path": "target/e2e-results/http/artifacts_1/summary.json",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "overlay_paths": [],
        "scenarios_selected": 4,
        "scenarios_passed": 1,
        "scenarios_failed": 1,
        "failed_scenarios": ["E2E-HTTP-02"],
        "expected_red": [
            {"scenario_id": "E2E-HTTP-03", "bead_id": "asupersync-x", "expected_text": "reset"}
        ],
        "not_run": [
            {"scenario_id": "E2E-HTTP-04", "reason": "no server", "waits_for": "asupersync-y"}
        ],
    });
    assert_eq!(validate_suite_summary_v3(&good), Vec::<String>::new());

    for (field, value, complaint) in [
        ("commit", serde_json::json!("main"), "full hash"),
        (
            "overlay_paths",
            serde_json::json!("src/lib.rs"),
            "overlay_paths must be",
        ),
        (
            "failed_scenarios",
            serde_json::json!([2]),
            "failed_scenarios must be",
        ),
        (
            "failed_scenarios",
            serde_json::json!([]),
            "must count failed_scenarios",
        ),
        (
            "scenarios_passed",
            serde_json::json!("1"),
            "scenarios_passed must be a count",
        ),
        (
            "scenarios_selected",
            serde_json::json!(5),
            "sum of the four groups",
        ),
        (
            "expected_red",
            serde_json::json!([{"scenario_id": "E2E-HTTP-03", "bead_id": "asupersync-x"}]),
            "each entry of expected_red needs",
        ),
        (
            "not_run",
            serde_json::json!(["E2E-HTTP-04"]),
            "each entry of not_run needs",
        ),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        let errors = validate_suite_summary_v3(&bad);
        assert!(
            errors.iter().any(|error| error.contains(complaint)),
            "{field} = {}: {errors:?}",
            bad[field]
        );
    }
}

#[test]
fn suite_summary_v3_rejects_missing_replay_metadata() {
    let payload: Value = serde_json::from_str(
        r#"{
            "schema_version": "e2e-suite-summary-v3",
            "suite_id": "scheduler_e2e",
            "scenario_id": "E2E-SUITE-SCHEDULER-WAKEUP",
            "seed": "0xDEADBEEF",
            "started_ts": "2026-02-19T03:00:00Z",
            "ended_ts": "2026-02-19T03:00:30Z",
            "status": "passed",
            "artifact_path": "target/e2e-results/scheduler/artifacts_20260219_030000/summary.json"
        }"#,
    )
    .expect("valid JSON");

    let errors = validate_suite_summary_v3(&payload);
    assert!(
        errors.iter().any(|msg| msg.contains("repro_command")),
        "expected missing replay metadata error, got: {errors:?}"
    );
}

#[test]
fn suite_summary_v3_rejects_bad_timestamp_order() {
    let payload: Value = serde_json::from_str(
        r#"{
            "schema_version": "e2e-suite-summary-v3",
            "suite_id": "combinators_e2e",
            "scenario_id": "E2E-SUITE-COMBINATORS",
            "seed": "0xDEADBEEF",
            "started_ts": "2026-02-19T03:01:00Z",
            "ended_ts": "2026-02-19T03:00:59Z",
            "status": "failed",
            "failure_class": "test_or_invariant_failure",
            "repro_command": "bash scripts/test_combinators.sh",
            "artifact_path": "target/e2e-results/combinators/artifacts_20260219_030000/summary.json"
        }"#,
    )
    .expect("valid JSON");

    let errors = validate_suite_summary_v3(&payload);
    assert!(
        errors
            .iter()
            .any(|msg| msg.contains("timestamp order invalid")),
        "expected timestamp-order failure, got: {errors:?}"
    );
}

#[test]
fn suite_summary_v3_failed_status_requires_failure_context() {
    let payload: Value = serde_json::from_str(
        r#"{
            "schema_version": "e2e-suite-summary-v3",
            "suite_id": "phase6_e2e",
            "scenario_id": "E2E-SUITE-PHASE6",
            "seed": "0xDEADBEEF",
            "started_ts": "2026-02-19T03:00:00Z",
            "ended_ts": "2026-02-19T03:00:30Z",
            "status": "failed",
            "failure_class": "none",
            "repro_command": "bash scripts/run_phase6_e2e.sh",
            "artifact_path": "target/phase6-e2e/artifacts_20260219_030000/summary.json"
        }"#,
    )
    .expect("valid JSON");

    let errors = validate_suite_summary_v3(&payload);
    assert!(
        errors
            .iter()
            .any(|msg| msg.contains("requires non-empty failure_class")),
        "expected failure-context validation error, got: {errors:?}"
    );
}

#[test]
fn e2e_runner_scripts_emit_required_summary_contract_fields() {
    let scripts = [
        "scripts/test_websocket_e2e.sh",
        "scripts/test_http_e2e.sh",
        "scripts/test_messaging_e2e.sh",
        "scripts/test_fabric_e2e.sh",
        "scripts/test_transport_e2e.sh",
        "scripts/test_database_e2e.sh",
        "scripts/test_distributed_e2e.sh",
        "scripts/test_h2_security_e2e.sh",
        "scripts/test_net_hardening_e2e.sh",
        "scripts/test_redis_e2e.sh",
        "scripts/test_combinators.sh",
        "scripts/test_cancel_attribution.sh",
        "scripts/test_scheduler_wakeup_e2e.sh",
        "scripts/run_dependency_sovereignty_e2e.sh",
        "scripts/test_wasm_packaged_bootstrap_e2e.sh",
        "scripts/test_wasm_packaged_cancellation_e2e.sh",
        "scripts/test_wasm_cross_framework_e2e.sh",
        "scripts/test_wasm_incident_forensics_e2e.sh",
        "scripts/test_doctor_remediation_verification_e2e.sh",
        "scripts/test_doctor_advanced_provenance_e2e.sh",
        "scripts/test_t6_data_path_e2e.sh",
        "scripts/run_phase6_e2e.sh",
    ];

    let required_fields = [
        "suite_id",
        "scenario_id",
        "seed",
        "started_ts",
        "ended_ts",
        "status",
        "repro_command",
    ];

    for script in scripts {
        let content = fs::read_to_string(script).expect("read e2e runner script");
        assert!(
            has_summary_schema_contract(&content),
            "script '{script}' missing required summary schema contract for e2e-suite-summary-v3"
        );
        for field in required_fields {
            assert!(
                has_summary_field_contract(&content, field),
                "script '{script}' missing required summary field contract: {field}"
            );
        }
        assert!(
            has_summary_field_contract(&content, "artifact_path")
                || has_summary_field_contract(&content, "artifact_dir"),
            "script '{script}' missing required artifact pointer contract (artifact_path or artifact_dir)"
        );
    }
}

#[test]
fn shell_runner_summaries_do_not_hardcode_rch_routed_success() {
    let scripts_dir = repo_root().join("scripts");

    for entry in fs::read_dir(&scripts_dir).expect("read scripts directory") {
        let path = entry.expect("read scripts directory entry").path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("sh") {
            continue;
        }

        let content = fs::read_to_string(&path).expect("read shell runner script");
        assert!(
            !content.contains("\"all_rch_routed\": true"),
            "script '{}' must compute all_rch_routed from rch fallback evidence instead of hardcoding success",
            path.display()
        );
    }
}

#[test]
fn shell_runner_rch_routed_summaries_include_fallback_counts() {
    let scripts_dir = repo_root().join("scripts");

    for entry in fs::read_dir(&scripts_dir).expect("read scripts directory") {
        let path = entry.expect("read scripts directory entry").path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("sh") {
            continue;
        }

        let content = fs::read_to_string(&path).expect("read shell runner script");
        if content.contains("all_rch_routed") {
            assert!(
                content.contains("rch_local_fallbacks"),
                "script '{}' reports all_rch_routed but omits rch_local_fallbacks",
                path.display()
            );
        }
    }
}

#[test]
fn wasm_cross_framework_runner_keeps_replay_corpus_and_delta_steps() {
    let content = fs::read_to_string("scripts/test_wasm_cross_framework_e2e.sh")
        .expect("read wasm cross-framework e2e runner script");

    for token in [
        "vanilla.browser_replay_schedule_fuzz_corpus",
        "schedule_permutation_fuzz_regression_corpus_artifact",
        "schedule_permutation_fuzz_corpus.json",
        "vanilla.browser_replay_delta_drift_bundle",
        "golden_trace_replay_delta_report_flags_fixture_drift",
        "golden_trace_replay_delta_triage_bundle.json",
    ] {
        assert!(
            content.contains(token),
            "wasm cross-framework runner missing replay-delta contract token: {token}"
        );
    }
}

#[test]
fn wasm_cross_framework_runner_emits_browser_matrix_contract_fields() {
    let content = fs::read_to_string("scripts/test_wasm_cross_framework_e2e.sh")
        .expect("read wasm cross-framework e2e runner script");

    for token in [
        "BROWSER_MATRIX=",
        "BROWSER_MATRIX_MODE=",
        "browser_matrix_mode",
        "browser_matrix",
    ] {
        assert!(
            content.contains(token),
            "wasm cross-framework runner missing browser-matrix token: {token}"
        );
    }
}

#[test]
fn wasm_cross_framework_runner_executes_rch_without_local_shell_wrapper() {
    let content = fs::read_to_string("scripts/test_wasm_cross_framework_e2e.sh")
        .expect("read wasm cross-framework e2e runner script");

    assert!(
        content.contains(
            "command=\"${RCH_BIN} exec -- env CARGO_TARGET_DIR=${target_dir} ${command_base}\""
        ),
        "cross-framework runner must render direct argv command provenance"
    );
    assert!(
        content.contains("run_step_command()"),
        "cross-framework runner must execute steps through the argv dispatcher"
    );
    assert!(
        content.contains(
            "\"${RCH_BIN}\" exec -- env \"CARGO_TARGET_DIR=${target_dir}\" \"${command_args[@]}\""
        ),
        "cross-framework runner must invoke rch directly with argv"
    );
    let rendered_command_wrapper = ["bash", " -lc \"${command}\""].concat();
    let step_command_wrapper = ["bash", " -lc \"${command_base}\""].concat();
    let forbidden = ["bash", " -lc"].concat();
    assert!(
        !content.contains(&rendered_command_wrapper),
        "cross-framework runner must not execute the rendered rch command string through a local shell"
    );
    assert!(
        !content.contains(&step_command_wrapper),
        "cross-framework runner must not execute step commands through a shell wrapper"
    );
    assert!(
        !content.contains(&forbidden),
        "cross-framework runner must not retain shell wrappers"
    );
    assert!(
        content.contains("target_dir=\"${TMPDIR:-/tmp}/"),
        "cross-framework runner target dirs must honor TMPDIR"
    );
}

#[test]
fn wasm_packaged_bootstrap_runner_emits_required_bundle_contract_tokens() {
    let content = fs::read_to_string("scripts/test_wasm_packaged_bootstrap_e2e.sh")
        .expect("read wasm packaged bootstrap e2e runner script");

    for token in [
        "e2e-wasm-packaged-bootstrap-load-reload",
        "E2E-SUITE-WASM-PACKAGED-BOOTSTRAP",
        "run-metadata.json",
        "log.jsonl",
        "steps.ndjson",
        "wasm-e2e-run-metadata-v1",
        "\"schema_version\": \"e2e-suite-summary-v3\"",
        "packaged_module_load",
        "bootstrap_to_runtime_ready",
        "reload_remount_cycle",
        "clean_shutdown",
    ] {
        assert!(
            content.contains(token),
            "wasm packaged bootstrap runner missing contract token: {token}"
        );
    }
}

#[test]
fn wasm_packaged_cancellation_runner_emits_required_bundle_contract_tokens() {
    let content = fs::read_to_string("scripts/test_wasm_packaged_cancellation_e2e.sh")
        .expect("read wasm packaged cancellation e2e runner script");

    for token in [
        "e2e-wasm-packaged-cancellation-quiescence",
        "E2E-SUITE-WASM-PACKAGED-CANCELLATION",
        "run-metadata.json",
        "log.jsonl",
        "steps.ndjson",
        "wasm-e2e-run-metadata-v1",
        "\"schema_version\": \"e2e-suite-summary-v3\"",
        "cancelled_bootstrap_retry_recovery",
        "render_restart_loser_drain",
        "nested_cancel_cascade_quiescence",
        "shutdown_obligation_cleanup",
    ] {
        assert!(
            content.contains(token),
            "wasm packaged cancellation runner missing contract token: {token}"
        );
    }
}

#[test]
fn run_all_orchestrator_keeps_log_quality_enforcement_hooks() {
    let content = fs::read_to_string("scripts/run_all_e2e.sh")
        .expect("read run_all_e2e.sh for quality gate checks");

    assert!(
        content.contains("validate_suite_summary_contract"),
        "run_all_e2e.sh must enforce suite summary contract validation"
    );
    assert!(
        content.contains("\"summary_schema_reason\""),
        "run_all_e2e.sh must emit schema validation reasons"
    );
    assert!(
        content.contains("failure_contract_violations"),
        "run_all_e2e.sh must track failure contract violations"
    );
    assert!(
        content.contains("LOG_QUALITY_MIN_SCORE"),
        "run_all_e2e.sh must expose a configurable log-quality threshold"
    );
    assert!(
        content.contains("\"log_quality_score\""),
        "run_all_e2e.sh manifest must emit log_quality_score"
    );
    assert!(
        content.contains("ARTIFACT_REDACTION_MODE=none is forbidden in CI"),
        "run_all_e2e.sh must reject CI redaction policy violations"
    );
    assert!(
        content.contains("artifact_manifest.ndjson") || content.contains("artifact_manifest.json"),
        "run_all_e2e.sh must emit artifact manifest"
    );
    assert!(
        content.contains("manifest_json") || content.contains("manifest_ndjson"),
        "run_all_e2e.sh must emit cross-suite manifest artifact"
    );
}

#[test]
fn run_all_orchestrator_enforces_redaction_mode_and_quality_threshold_contract() {
    let content =
        fs::read_to_string("scripts/run_all_e2e.sh").expect("read run_all_e2e.sh contract");

    for token in [
        "ARTIFACT_REDACTION_MODE must be one of: metadata_only, none, strict",
        "ARTIFACT_REDACTION_MODE=none is forbidden in CI",
        "ARTIFACT_RETENTION_DAYS_LOCAL must be greater than 0",
        "ARTIFACT_RETENTION_DAYS_CI must be greater than 0",
        "LOG_QUALITY_MIN_SCORE must be numeric (0-100)",
        "LOG_QUALITY_MIN_SCORE must be within 0..100",
        "--arg redaction_mode",
        "\"log_quality_threshold\"",
        "\"log_quality_gate_ok\"",
        "\"summary_schema_reason\"",
    ] {
        assert!(
            content.contains(token),
            "run_all_e2e.sh missing redaction/quality contract token: {token}"
        );
    }
}

#[test]
fn verify_matrix_emits_lifecycle_with_redaction_mode_contract() {
    let _guard = verify_matrix_lock();
    let output = Command::new("bash")
        .arg("scripts/run_all_e2e.sh")
        .arg("--verify-matrix")
        .env("ARTIFACT_REDACTION_MODE", "strict")
        .env("LOG_QUALITY_MIN_SCORE", "85")
        .current_dir(repo_root())
        .output()
        .expect("run verify-matrix");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "verify-matrix failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let lifecycle_path =
        parse_lifecycle_path(&stdout).expect("verify-matrix output should include lifecycle path");
    let lifecycle_json = fs::read_to_string(&lifecycle_path)
        .unwrap_or_else(|err| panic!("read lifecycle artifact at {lifecycle_path}: {err}"));
    let lifecycle: Value =
        serde_json::from_str(&lifecycle_json).expect("parse lifecycle artifact JSON");

    assert_eq!(
        lifecycle
            .get("schema_version")
            .and_then(Value::as_str)
            .unwrap_or(""),
        "e2e-artifact-lifecycle-policy-v1",
        "unexpected lifecycle schema_version"
    );
    assert_eq!(
        lifecycle
            .get("redaction_policy")
            .and_then(|policy| policy.get("mode"))
            .and_then(Value::as_str)
            .unwrap_or(""),
        "strict",
        "lifecycle artifact should preserve selected redaction mode"
    );
    assert!(
        lifecycle
            .get("retention_days")
            .and_then(Value::as_i64)
            .is_some_and(|days| days > 0),
        "retention_days must be positive"
    );
    assert!(
        lifecycle
            .get("suites")
            .and_then(Value::as_array)
            .is_some_and(|rows| !rows.is_empty()),
        "suites matrix must be non-empty"
    );
}

#[test]
fn verify_matrix_rejects_none_redaction_mode_in_ci() {
    let _guard = verify_matrix_lock();
    let output = Command::new("bash")
        .arg("scripts/run_all_e2e.sh")
        .arg("--verify-matrix")
        .env("CI", "1")
        .env("ARTIFACT_REDACTION_MODE", "none")
        .current_dir(repo_root())
        .output()
        .expect("run verify-matrix with CI redaction policy violation");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "verify-matrix should fail when CI uses ARTIFACT_REDACTION_MODE=none"
    );
    assert!(
        stderr.contains("ARTIFACT_REDACTION_MODE=none is forbidden in CI"),
        "expected CI redaction policy error, got stderr:\n{stderr}"
    );
}

#[test]
fn verify_matrix_rejects_non_positive_retention_days() {
    let _guard = verify_matrix_lock();
    let output = Command::new("bash")
        .arg("scripts/run_all_e2e.sh")
        .arg("--verify-matrix")
        .env("ARTIFACT_RETENTION_DAYS_LOCAL", "0")
        .current_dir(repo_root())
        .output()
        .expect("run verify-matrix with invalid retention policy");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "verify-matrix should fail when ARTIFACT_RETENTION_DAYS_LOCAL=0"
    );
    assert!(
        stderr.contains("ARTIFACT_RETENTION_DAYS_LOCAL must be greater than 0"),
        "expected retention policy error, got stderr:\n{stderr}"
    );
}

/// Runs copies of the real runner and of real suite scripts in a temporary
/// project, with fake suites or a fake `rch` (asupersync-bi2462.291).
#[cfg(unix)]
mod runner_verdicts {
    use super::{repo_root, validate_suite_summary_v3};
    use serde_json::Value;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::time::{Duration, SystemTime};
    use tempfile::TempDir;

    /// Stands in for every registered suite: green with three tests, unless a
    /// case plants other values in `fake/<script>`.
    const FAKE_SUITE: &str = r#"#!/usr/bin/env bash
root="$(cd "$(dirname "$0")/.." && pwd)"
me="$(basename "$0")"
status=passed; tests=',"tests_passed":3'; code=0; write=1
[ -f "$root/fake/$me" ] && . "$root/fake/$me"
echo ran >> "$root/ran.txt"
if [ "$write" = 1 ]; then
    dir="$root/target/fake/$me"
    mkdir -p "$dir"
    printf '{"schema_version":"e2e-suite-summary-v3","suite_id":"s","scenario_id":"S","seed":"1","started_ts":"t","ended_ts":"t","status":"%s","repro_command":"r","artifact_path":"p"%s}' "$status" "$tests" > "$dir/summary.json"
    echo "  Summary: $dir/summary.json"
fi
exit "$code"
"#;

    const HTTP: &str = "test_http_e2e.sh";

    fn write_executable(path: &Path, content: &str) {
        fs::write(path, content).expect("write script");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("make executable");
    }

    fn copy_script(project: &Path, name: &str) {
        let content = fs::read_to_string(repo_root().join("scripts").join(name))
            .unwrap_or_else(|error| panic!("read scripts/{name}: {error}"));
        write_executable(&project.join("scripts").join(name), &content);
    }

    fn runner(project: &Path) -> PathBuf {
        project.join("scripts/run_all_e2e.sh")
    }

    /// Replaces text in the copy of the runner, and insists that it was there.
    fn change_runner(project: &Path, from: &str, to: &str) {
        let content = fs::read_to_string(runner(project)).expect("read runner copy");
        assert!(content.contains(from), "the runner has no `{from}`");
        fs::write(runner(project), content.replacen(from, to, 1)).expect("write runner copy");
    }

    fn plant(project: &Path, script: &str, result: &str) {
        fs::write(project.join("fake").join(script), result).expect("plant suite result");
    }

    fn project() -> TempDir {
        let project = tempfile::tempdir().expect("create project");
        let root = project.path();
        fs::create_dir(root.join("scripts")).expect("create scripts");
        fs::create_dir(root.join("fake")).expect("create fake");
        copy_script(root, "run_all_e2e.sh");
        copy_script(root, "run_raptorq_e2e.sh");
        let content = fs::read_to_string(runner(root)).expect("read runner copy");
        let mut suites = 0;
        for line in content.lines() {
            let script = line
                .trim()
                .split_once("]=\"")
                .and_then(|(_, value)| value.strip_suffix('"'));
            if let Some(script) = script.filter(|value| value.ends_with(".sh")) {
                write_executable(&root.join("scripts").join(script), FAKE_SUITE);
                suites += 1;
            }
        }
        assert!(suites > 30, "found only {suites} registered suites");
        project
    }

    fn run(project: &Path, args: &[&str]) -> Output {
        Command::new("bash")
            .arg(runner(project))
            .args(args)
            .current_dir(project)
            .output()
            .expect("run the runner")
    }

    /// Plants a fault, runs the runner and checks its exit code and how many
    /// suites really ran.
    fn check(name: &str, fault: fn(&Path), args: &[&str], exit: i32, suites_run: usize) -> String {
        let project = project();
        fault(project.path());
        let output = run(project.path(), args);
        let ran = fs::read_to_string(project.path().join("ran.txt")).unwrap_or_default();
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            (output.status.code(), ran.lines().count()),
            (Some(exit), suites_run),
            "{name}: (exit code, suites run)\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        stdout
    }

    fn no_fault(_: &Path) {}

    #[test]
    fn a_named_suite_runs_even_when_the_default_order_leaves_it_out() {
        for suite in ["http", "server-stack", "agent-dx", "sched-perf"] {
            check(suite, no_fault, &["--suite", suite], 0, 1);
        }
        check(
            "red on-demand suite",
            |root| plant(root, "run_server_stack_e2e.sh", "status=failed\ncode=1\n"),
            &["--suite", "server-stack"],
            1,
            1,
        );
        let list = check("list", no_fault, &["--list"], 0, 0);
        for suite in ["http", "server-stack", "agent-dx", "sched-perf"] {
            assert!(
                list.contains(&format!("  {suite}  (")),
                "no {suite} in:\n{list}"
            );
        }
    }

    #[test]
    fn a_run_that_executes_no_suite_fails() {
        check("unknown", no_fault, &["--suite", "nonsense"], 1, 0);
        check(
            "empty default order",
            |root| change_runner(root, "SUITE_ORDER=(\n", "SUITE_ORDER=()\nIGNORED=(\n"),
            &[],
            1,
            0,
        );
        check(
            "script not executable",
            |root| {
                let script = root.join("scripts").join(HTTP);
                fs::set_permissions(script, fs::Permissions::from_mode(0o644)).expect("chmod");
            },
            &["--suite", "http"],
            1,
            0,
        );
        check(
            "script missing",
            |root| {
                fs::rename(root.join("scripts").join(HTTP), root.join("moved.sh")).expect("move");
            },
            &["--suite", "http"],
            1,
            0,
        );
    }

    #[test]
    fn a_suite_passes_only_with_passed_tests_in_a_summary_of_this_run() {
        let http = &["--suite", "http"];
        check(
            "zero tests",
            |root| plant(root, HTTP, "tests=',\"tests_passed\":0'\n"),
            http,
            1,
            1,
        );
        check(
            "no test count",
            |root| plant(root, HTTP, "tests=\n"),
            http,
            1,
            1,
        );
        check(
            "exit 0 with a failed summary",
            |root| plant(root, HTTP, "status=failed\n"),
            http,
            1,
            1,
        );
        check(
            "green summary of an earlier run",
            |root| {
                plant(root, HTTP, "write=0\n");
                let earlier = root.join("target/e2e-results/http/artifacts_old");
                fs::create_dir_all(&earlier).expect("create earlier artifacts");
                let summary = earlier.join("summary.json");
                let green = r#"{"schema_version":"e2e-suite-summary-v3","suite_id":"s","scenario_id":"S","seed":"1","started_ts":"t","ended_ts":"t","status":"passed","repro_command":"r","artifact_path":"p","tests_passed":3}"#;
                fs::write(&summary, green).expect("write earlier summary");
                fs::File::options()
                    .write(true)
                    .open(&summary)
                    .and_then(|file| {
                        file.set_modified(SystemTime::now() - Duration::from_secs(3600))
                    })
                    .expect("age the earlier summary");
            },
            http,
            2,
            1,
        );
    }

    #[test]
    fn the_matrix_fails_for_a_registered_suite_in_no_list() {
        check("complete matrix", no_fault, &["--verify-matrix"], 0, 0);
        check(
            "unlisted suite",
            |root| {
                let entry = "    [http]=\"test_http_e2e.sh\"\n";
                change_runner(
                    root,
                    entry,
                    &format!("{entry}    [orphan]=\"test_http_e2e.sh\"\n"),
                );
            },
            &["--verify-matrix"],
            1,
            0,
        );
    }

    #[test]
    fn a_green_suite_log_gives_a_readable_summary() {
        let project = tempfile::tempdir().expect("create project");
        let root = project.path();
        fs::create_dir(root.join("scripts")).expect("create scripts");
        copy_script(root, "e2e_suite_lib.sh");
        let rch = root.join("fake_rch.sh");
        // The distributed suite wants an exact number of process tests. The stand-in reads it from
        // that script, so a new scenario needs no second edit here.
        write_executable(
            &rch,
            r#"#!/usr/bin/env bash
tests=3
case "$*" in *distributed_process_e2e*)
    tests=$(sed -n 's/.*"$PROCESS_PASSED" -ne \([0-9]*\) .*/\1/p' scripts/test_distributed_e2e.sh)
esac
echo "running $tests tests"
for ((test = 1; test <= tests; test++)); do echo "test one::t$test ... ok"; done
echo "test result: ok. $tests passed; 0 failed; 0 ignored"
"#,
        );
        for suite in [
            "database",
            "distributed",
            "fabric",
            "h2_security",
            "http",
            "messaging",
            "transport",
            "websocket",
        ] {
            let script = format!("test_{suite}_e2e.sh");
            copy_script(root, &script);
            let output = Command::new("bash")
                .arg(root.join("scripts").join(&script))
                .env("RCH_BIN", &rch)
                .current_dir(root)
                .output()
                .expect("run suite script");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{suite}:\n{stdout}\n{stderr}");
            let path = stdout
                .lines()
                .find_map(|line| line.split_once("Summary:").map(|(_, path)| path.trim()))
                .unwrap_or_else(|| panic!("{suite} names no summary:\n{stdout}"));
            let text = fs::read_to_string(path).expect("read summary");
            let summary: Value = serde_json::from_str(&text)
                .unwrap_or_else(|error| panic!("{suite}: {error} in\n{text}"));
            assert_eq!(validate_suite_summary_v3(&summary), Vec::<String>::new());
            assert_eq!(summary["status"], "passed", "{suite}");
            assert!(
                summary["tests_passed"].as_u64() > Some(0),
                "{suite}: {text}"
            );
            assert_eq!(summary["tests_failed"], 0, "{suite}");
        }
    }

    #[test]
    fn no_script_counts_with_a_second_zero() {
        for entry in fs::read_dir(repo_root().join("scripts")).expect("list scripts") {
            let path = entry.expect("read entry").path();
            if path.extension().is_none_or(|extension| extension != "sh") {
                continue;
            }
            let content = fs::read_to_string(&path).expect("read script");
            for (index, line) in content.lines().enumerate() {
                let code = !line.trim_start().starts_with('#');
                assert!(
                    !(code && line.contains("grep -c") && line.contains("|| echo")),
                    "{}:{}: use count_matches, this prints two numbers: {line}",
                    path.display(),
                    index + 1
                );
            }
        }
    }
}

#[test]
fn dependency_sovereignty_runner_is_registered_and_fail_closed() {
    let runner = fs::read_to_string("scripts/run_dependency_sovereignty_e2e.sh")
        .expect("read dependency-sovereignty runner");
    let orchestrator = fs::read_to_string("scripts/run_all_e2e.sh").expect("read E2E orchestrator");

    for token in [
        "summary.json",
        "events.ndjson",
        "scenarios.ndjson",
        "validation_stages.ndjson",
        "artifact_manifest.ndjson",
        "environment.json",
        "repro_manifest.json",
        "latest.json",
        "latest_success.json",
        "RCH_REQUIRE_REMOTE=1",
        "local Cargo fallback refused",
        "ASSERTION_FAILURE",
        "COMMAND_FAILURE",
        "TIMEOUT",
        "SIGNAL",
        "UNSUPPORTED_PLATFORM",
        "BLOCKED_RCH",
        "LOCAL_FALLBACK",
        "CORRUPT_SUMMARY",
        "MISSING_ARTIFACT",
        "REPLAY_FAILURE",
        "CLEANUP_FAILURE",
        "VER_A2_CANARY_SECRET_DO_NOT_RETAIN",
        "artifacts/dependency_failure_injection_matrix_v1.json",
        "failure-injection-contract",
        "dependency_failure_injection_matrix_contract",
        "ver-a4-failure-injection-contract",
        "artifacts/dependency_real_service_fixture_matrix_v1.json",
        "real-service-fixture-contract",
        "dependency_real_service_fixture_contract",
        "ver-a3-real-service-fixture-contract",
        "artifacts/dependency_feature_platform_consumer_matrix_v1.json",
        "feature-platform-consumer-contract",
        "dependency_feature_platform_consumer_matrix_contract",
        "ver-a5-feature-platform-consumer-contract",
        "artifacts/dependency_verification_final_signoff_v1.json",
        "aggregate-signoff-contract",
        "dependency_verification_final_signoff_contract",
        "ver-a6-aggregate-signoff-contract",
        "atp_version_artifacts",
        "dep-sovereignty-asupersync_d24mms_11_d22341de8339",
        "--lib --test atp_cdc_deduplication toolchain_version_detection",
        "CAP-ATP-VERSION-SCANNER",
        "d24mms-11-artifact-version-reassembly",
        "temp_artifacts",
        "tests/temp_artifact_lifecycle.rs",
        "CAP-TEMP-ARTIFACTS",
        "d24mms-5-temp-artifact-lifecycle",
        "cargo check --locked -p asupersync --no-default-features --lib",
        "--features test-internals --lib",
        "--features benchmark-adapters --lib",
        "--features cli --bin asupersync",
        "--features cli,test-internals,benchmark-adapters",
        "--lib --bin asupersync",
        "pack_small_files_",
        "quic_prepare_source_manifest_hashes_files_with_streaming_digests",
        "tempfile_claim_time_profile_checkpoint_is_source_pinned_and_fail_closed",
        "src/atp/benchmark/suite.rs",
        "src/net/atp/transport_quic/mod.rs",
        "src/net/atp/transport_rq/mod.rs",
        "src/net/atp/transport_rq/transport_rq_tests.rs",
        "src/test_logging.rs",
        "REPRO_COMMAND",
        "--argjson feature_flags",
        "feature_flags: $feature_flags",
        "artifacts/dormant_e2e_inventory_v1.json",
        "scripts/fs_parity_proof_runner.sh",
        "scripts/cross_subsystem_recovery_proof_runner.sh",
        "scripts/distributed_hash_snapshot_recovery_proof_runner.sh",
        "dormant-e2e-filesystem-recovery",
        "dormant-e2e-cross-subsystem-recovery",
        "dormant-e2e-distributed-recovery",
        "dormant-e2e-aggregate-signoff",
        "dormant-e2e-disposition-report-v1",
        "DORMANT-FS-001",
        "dormant-fs-bounded-partial-traversal",
        "DORMANT-INT-005",
        "PLACEHOLDER_NOT_EVIDENCE",
        "dormant_expected_ids_json",
        "validate_dormant_lane_report",
        "validate_dormant_sources",
        "awk 'END { print NR }'",
        "receipt_complete",
        "cleanup_complete",
        "deleted_or_migrated: false",
        "dormant_disposition_reports",
    ] {
        assert!(
            runner.contains(token),
            "dependency-sovereignty runner missing contract token: {token}"
        );
    }

    for token in [
        "[dependency-sovereignty]=\"run_dependency_sovereignty_e2e.sh\"",
        "[dependency-sovereignty]=\"target/e2e-results/dependency-sovereignty\"",
        "[dependency-sovereignty]=\"E2E-SUITE-DEPENDENCY-SOVEREIGNTY\"",
        "--scenario is supported only with --suite dependency-sovereignty",
        "Unknown dependency sovereignty scenario",
        "suite_args=(--scenario \"$SCENARIO_FILTER\")",
        "bash \"$script_path\" \"${suite_args[@]}\"",
        "replay_command=\"RCH_REQUIRE_REMOTE=1 ${replay_command} --scenario ${SCENARIO_FILTER}\"",
    ] {
        assert!(
            orchestrator.contains(token),
            "run_all_e2e.sh missing dependency-sovereignty registration: {token}"
        );
    }

    let scenario_guard = orchestrator
        .find("Unknown dependency sovereignty scenario")
        .expect("outer scenario guard");
    let report_creation = orchestrator
        .find("mkdir -p \"$REPORT_DIR\"")
        .expect("orchestrator report creation");
    assert!(
        scenario_guard < report_creation,
        "unknown dependency scenarios must be rejected before report creation"
    );
}

#[test]
fn dependency_sovereignty_lists_every_dormant_inventory_scenario() {
    let inventory: Value = serde_json::from_str(
        &fs::read_to_string("artifacts/dormant_e2e_inventory_v1.json")
            .expect("read dormant E2E inventory"),
    )
    .expect("parse dormant E2E inventory");
    let expected = inventory["test_inventory"]
        .as_array()
        .expect("dormant test_inventory array")
        .iter()
        .map(|row| {
            row["scenario_id"]
                .as_str()
                .expect("dormant scenario_id")
                .to_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(expected.len(), 27, "inventory entrypoint count drift");

    let output = Command::new("bash")
        .arg("scripts/run_dependency_sovereignty_e2e.sh")
        .arg("--list")
        .current_dir(repo_root())
        .output()
        .expect("list dependency-sovereignty scenarios");
    assert!(
        output.status.success(),
        "scenario list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let listed = String::from_utf8(output.stdout)
        .expect("scenario list must be UTF-8")
        .lines()
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();

    for scenario_id in &expected {
        assert_eq!(
            listed
                .iter()
                .filter(|listed| *listed == scenario_id)
                .count(),
            1,
            "dormant scenario must be listed exactly once: {scenario_id}"
        );
    }
    for lane in [
        "dormant-e2e-filesystem-recovery",
        "dormant-e2e-cross-subsystem-recovery",
        "dormant-e2e-distributed-recovery",
        "dormant-e2e-aggregate-signoff",
    ] {
        assert!(
            listed.iter().any(|listed| listed == lane),
            "canonical dormant lane missing from --list: {lane}"
        );
    }

    let modules = inventory["modules"]
        .as_array()
        .expect("dormant modules array");
    assert_eq!(modules.len(), 3, "dormant source module count drift");
    for module in modules {
        let relative = module["path"].as_str().expect("module path");
        let source = fs::read_to_string(relative)
            .unwrap_or_else(|error| panic!("read preserved dormant source {relative}: {error}"));
        assert_eq!(
            source.lines().count(),
            module["line_count"].as_u64().expect("module line_count") as usize,
            "preserved dormant source line-count drift: {relative}"
        );
    }
}

#[test]
fn run_all_orchestrator_rejects_invalid_dependency_scenario_boundaries() {
    let cases = [
        (
            vec!["--scenario", "atp_version_artifacts"],
            "--scenario is supported only with --suite dependency-sovereignty",
        ),
        (
            vec![
                "--suite",
                "websocket",
                "--scenario",
                "atp_version_artifacts",
            ],
            "--scenario is supported only with --suite dependency-sovereignty",
        ),
        (
            vec![
                "--suite",
                "dependency-sovereignty",
                "--scenario",
                "first",
                "--scenario",
                "second",
            ],
            "Only one --scenario value is supported",
        ),
        (
            vec![
                "--suite",
                "dependency-sovereignty",
                "--scenario",
                "../escape",
            ],
            "Invalid scenario ID",
        ),
        (
            vec![
                "--suite",
                "dependency-sovereignty",
                "--scenario",
                "unknown_scenario",
            ],
            "Unknown dependency sovereignty scenario: unknown_scenario",
        ),
        (
            vec![
                "--suite",
                "dependency-sovereignty",
                "--scenario",
                "DORMANT-INT-999",
            ],
            "Unknown dependency sovereignty scenario: DORMANT-INT-999",
        ),
    ];

    for (args, expected_error) in cases {
        let output = Command::new("bash")
            .arg("scripts/run_all_e2e.sh")
            .args(&args)
            .current_dir(repo_root())
            .output()
            .expect("run all-E2E invalid scenario case");
        assert_eq!(
            output.status.code(),
            Some(1),
            "invalid args {args:?} must fail before suite execution\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected_error),
            "invalid args {args:?} missing expected error {expected_error:?}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn dependency_sovereignty_runner_rejects_invalid_cli_boundaries() {
    let cases = [
        vec!["--scenario", "not-a-scenario"],
        vec!["--run-id", "../escape"],
        vec!["--timeout", "0"],
    ];

    for args in cases {
        let output = Command::new("bash")
            .arg("scripts/run_dependency_sovereignty_e2e.sh")
            .args(&args)
            .current_dir(repo_root())
            .output()
            .expect("run dependency-sovereignty invalid CLI case");
        assert_eq!(
            output.status.code(),
            Some(64),
            "invalid args {args:?} must fail with usage status 64\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn dependency_sovereignty_smoke_emits_complete_redacted_bundle() {
    let output_root = repo_root()
        .join("target")
        .join("e2e-results")
        .join("dependency-sovereignty-contract");
    let run_id = format!("contract-{}", std::process::id());
    let run_dir = output_root.join(&run_id);
    let output = Command::new("bash")
        .arg("scripts/run_dependency_sovereignty_e2e.sh")
        .arg("--run-id")
        .arg(&run_id)
        .env("DEPENDENCY_SOVEREIGNTY_OUTPUT_ROOT", &output_root)
        .env("TEST_SEED", "4242")
        .current_dir(repo_root())
        .output()
        .expect("run dependency-sovereignty smoke");

    assert!(
        output.status.success(),
        "dependency-sovereignty smoke failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let required_files = [
        "summary.json",
        "events.ndjson",
        "scenarios.ndjson",
        "validation_stages.ndjson",
        "artifact_manifest.ndjson",
        "environment.json",
        "repro_manifest.json",
        "catalog/ver-a2-catalog.stdout.log",
        "catalog/ver-a2-catalog.stderr.log",
        "runner-contract/ver-a2-runner-contract.stdout.log",
        "runner-contract/ver-a2-runner-contract.stderr.log",
    ];
    for relative in required_files {
        let path = run_dir.join(relative);
        assert!(
            path.is_file(),
            "dependency-sovereignty bundle missing {}",
            path.display()
        );
    }

    let summary: Value = serde_json::from_str(
        &fs::read_to_string(run_dir.join("summary.json")).expect("read suite summary"),
    )
    .expect("parse suite summary");
    assert_eq!(summary["schema_version"], "e2e-suite-summary-v3");
    assert_eq!(summary["status"], "passed");
    assert_eq!(summary["counts"]["total"], 2);
    assert_eq!(summary["counts"]["passed"], 2);
    assert_eq!(summary["counts"]["failed"], 0);
    assert_eq!(
        summary["artifacts"]["dormant_disposition_reports"],
        serde_json::json!([]),
        "contract-only smoke must not fabricate dormant execution evidence"
    );
    assert!(
        summary["artifact_path"]
            .as_str()
            .is_some_and(|path| path.ends_with("summary.json"))
    );

    let scenarios = fs::read_to_string(run_dir.join("scenarios.ndjson"))
        .expect("read scenario event rows")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("parse scenario event row"))
        .collect::<Vec<_>>();
    assert_eq!(scenarios.len(), 2);
    for row in &scenarios {
        for field in [
            "schema_version",
            "run_id",
            "bead_id",
            "track_id",
            "capability_ids",
            "scenario_id",
            "step_id",
            "validation_surface",
            "profile_family",
            "feature_flags",
            "seed_or_fixture_id",
            "config_snapshot_ref",
            "command",
            "expected_outcome",
            "observed_outcome",
            "exit_code",
            "signal",
            "monotonic_elapsed_ms",
            "artifacts",
            "rch",
            "evidence_owner",
            "service_tool_versions",
            "redaction_policy",
            "cleanup_result",
            "replay_pointer",
        ] {
            assert!(
                row.get(field).is_some(),
                "scenario event missing required field {field}: {row}"
            );
        }
        assert_eq!(row["observed_outcome"], "PASSED");
        assert_eq!(row["cleanup_result"], "passed");
    }

    let classifier_log =
        fs::read_to_string(run_dir.join("runner-contract/ver-a2-runner-contract.stdout.log"))
            .expect("read classifier log");
    for fixture in [
        "happy-path",
        "assertion-failure",
        "command-failure",
        "timeout",
        "signal",
        "unsupported-platform",
        "blocked-rch",
        "local-fallback",
        "corrupt-summary",
        "missing-artifact",
        "replay-failure",
        "cleanup-failure",
        "redaction-canary",
    ] {
        assert!(
            classifier_log.contains(&format!("fixture={fixture}")),
            "classifier log missing fixture {fixture}"
        );
    }
    assert!(
        !classifier_log.contains("VER_A2_CANARY_SECRET_DO_NOT_RETAIN"),
        "redaction canary leaked into retained classifier log"
    );

    for pointer in ["latest.json", "latest_success.json"] {
        let path = output_root.join(pointer);
        let value: Value = serde_json::from_str(
            &fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display())),
        )
        .expect("parse dependency-sovereignty pointer");
        assert_eq!(value["run_id"], run_id);
        assert_eq!(value["status"], "passed");
    }
}
