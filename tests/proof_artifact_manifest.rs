//! Proof artifact manifest format validation (bd-2rhiq).
//!
//! Validates that the proof runner (scripts/run_proof_checks.sh) produces
//! a well-formed manifest.json conforming to the expected schema.
//!
//! The manifest schema is:
//!   {
//!     "version": "1.0.0",
//!     "bead": string,
//!     "started_at": ISO-8601,
//!     "finished_at": ISO-8601,
//!     "git_sha": string,
//!     "git_branch": string,
//!     "total": u32,
//!     "passed": u32,
//!     "failed": u32,
//!     "skipped": u32,
//!     "status": "pass" | "fail",
//!     "not_attempted": [string],  // checks a failed prerequisite left out
//!     "checks": [
//!       {
//!         "name": string,
//!         "category": string,
//!         "status": "pass" | "fail" | "skip",
//!         "elapsed_s": u32,
//!         "log": string,
//!         "tests": object         // cargo test lanes: `main_watchdog.py tests-ran`
//!       }
//!     ]
//!   }
//!
//! Cross-references:
//!   Proof runner: scripts/run_proof_checks.sh
//!   CI workflow:  .github/workflows/ci.yml (proof-checks job)

use serde_json::Value;

/// Exercise shell dispatch only: callbacks record their arguments instead of
/// running proof tools. These assertions are not evidence for any Rust lane.
#[cfg(unix)]
#[test]
fn proof_runner_stops_at_failed_prerequisites_without_dropping_success_checks() {
    let runner = include_str!("../scripts/run_proof_checks.sh");
    let suite = runner
        .split_once("run_suite() {\n")
        .expect("suite entry point")
        .1
        .split_once("# ---- Generate manifest ----")
        .expect("manifest remains outside the suite")
        .0;
    let expected = [
        "Native parked-task cancellation boundary",
        "Published v0.4.4 downstream cancellation compatibility",
        "Certificate verification",
        "Obligation formal checks",
        "Lab oracle invariant checks",
        "Cancellation protocol tests",
        "Combinator algebraic laws",
        "TLA+ export smoke test",
        "Trace canonicalization",
        "Lease semantics and liveness",
        "Close quiescence regression",
        "Refinement conformance",
        "DPOR exploration",
        "TLA+ bounded model check",
        "Lean proof build",
    ];
    for (fail_at, lean_status, expected_count) in [(1, 0, 1), (2, 0, 2), (0, 1, 14), (0, 0, 15)] {
        let script = format!(
            r#"set -euo pipefail
FAILED=0
CALLS=0
TOTAL=0
ARTIFACTS_DIR=dispatch-test-only
RESULTS=()
run_check() {{
    CALLS=$((CALLS + 1))
    TOTAL=$((TOTAL + 1))
    printf 'DISPATCH:%s\n' "$1"
    if (( CALLS == {fail_at} )); then FAILED=$((FAILED + 1)); fi
}}
run_check_optional() {{ run_check "$@"; }}
# Keep the optional Lean branch independent of the test host's installation.
command() {{ return {lean_status}; }}
run_suite() {{
{suite}
printf 'FAILURES:%s\n' "$FAILED"
printf 'TOTAL:%s\n' "$TOTAL"
"#
        );
        let output = std::process::Command::new("bash")
            .arg("-c")
            .arg(script)
            .output()
            .expect("execute shell dispatch regression");
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 shell output");
        let checks: Vec<_> = stdout
            .lines()
            .filter_map(|line| line.strip_prefix("DISPATCH:"))
            .collect();
        assert_eq!(checks, expected[..expected_count], "{stdout}");
        let expected_total = if fail_at == 0 { 15 } else { expected_count };
        assert!(
            stdout.contains(&format!("TOTAL:{expected_total}\n")),
            "{stdout}"
        );
        assert!(stdout.contains(if fail_at == 0 {
            "FAILURES:0"
        } else {
            "FAILURES:1"
        }));
    }
}

/// Prints the planted log of the target or unit-test filter a lane asks for.
#[cfg(unix)]
const STAND_IN_RCH: &str = r#"#!/bin/sh
args="$*"
case "$args" in
    *v044_cancel_compat_consumer*) name=v044 ;;
    *"--test "*) name=${args#*--test }; name=${name%% *} ;;
    *) name=${args#*--lib }; name=${name%% *} ;;
esac
cat "$PLANTED/$name.log"
exit "$(cat "$PLANTED/$name.exit")"
"#;

/// What one cargo test command prints: `tests` with their result words.
#[cfg(unix)]
fn planted_test_log(target: &str, tests: &[(&str, &str)], filtered: usize) -> (String, i32) {
    let count = |word: &str| tests.iter().filter(|(_, result)| *result == word).count();
    let failed = count("FAILED");
    let exit = if failed == 0 { 0 } else { 101 };
    let rows: String = tests
        .iter()
        .map(|(name, result)| format!("test {name} ... {result}\n"))
        .collect();
    let log = format!(
        "     Running tests/{target}.rs (target/debug/deps/{target}-0abc)\nrunning {} tests\n{rows}\ntest result: {}. {} passed; {failed} failed; {} ignored; 0 measured; {filtered} filtered out; finished in 0.01s\n  Remote command finished: exit={exit} in 10ms\n",
        tests.len(),
        if failed == 0 { "ok" } else { "FAILED" },
        count("ok"),
        count("ignored"),
    );
    (log, exit)
}

/// The whole runner against planted cargo logs. Cargo exits 0 for a target that is compiled
/// out, for a filter that matches nothing and for ignored tests, so the exit code alone read
/// all of these as passed, and a red DPOR run or a violated TLA+ invariant counted as skipped
/// (asupersync-bi2462.184). This is no evidence for any Rust lane.
#[cfg(unix)]
#[test]
fn proof_runner_fails_a_lane_whose_target_ran_no_test() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    // (case, the target it plants, its tests, exit code of TLC, failing checks, skipped checks)
    type Case<'a> = (
        &'a str,
        &'a str,
        &'a [(&'a str, &'a str)],
        Option<i32>,
        &'a [&'a str],
        &'a [&'a str],
    );
    const NATIVE: &str = "runtime_abort_vs_cancel_semantics_audit";
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let runner = include_str!("../scripts/run_proof_checks.sh");
    let sentinels: Vec<(&str, &str)> = runner
        .split_once("for required_test in \\\n")
        .expect("sentinel list")
        .1
        .split_once("\n    do\n")
        .expect("end of the sentinel list")
        .0
        .lines()
        .map(|line| (line.trim().trim_end_matches(" \\"), "ok"))
        .collect();
    let lanes: Vec<&str> = runner
        .lines()
        .filter_map(|line| line.trim().strip_prefix("run_test_lane "))
        .map(|call| {
            let mut words = call.split(' ');
            let target = words.next().expect("lane names its target");
            if target == "lib" {
                words.next().expect("unit test lane names its filter")
            } else {
                target
            }
        })
        .collect();
    assert_eq!(lanes.len(), 11, "every cargo test lane counts its tests");

    let passed = [("one", "ok"), ("two", "ok")];
    let red = [("one", "ok"), ("two", "FAILED")];
    let ignored = [("one", "ok"), ("two", "ignored")];
    let cases: [Case<'_>; 7] = [
        ("control", "lease_semantics", &passed, Some(0), &[], &[]),
        (
            "empty_target",
            "lease_semantics",
            &[],
            Some(0),
            &["Lease semantics and liveness"],
            &[],
        ),
        (
            "empty_filter",
            "lab::oracle",
            &[],
            Some(0),
            &["Lab oracle invariant checks"],
            &[],
        ),
        (
            "ignored_test",
            "refinement_conformance",
            &ignored,
            Some(0),
            &["Refinement conformance"],
            &[],
        ),
        (
            "red_dpor",
            "dpor_exploration",
            &red,
            Some(0),
            &["DPOR exploration"],
            &[],
        ),
        (
            "tla_violation",
            "lease_semantics",
            &passed,
            Some(12),
            &["TLA+ bounded model check"],
            &[],
        ),
        (
            "no_tlc",
            "lease_semantics",
            &passed,
            None,
            &[],
            &["TLA+ bounded model check"],
        ),
    ];
    let root = tempfile::tempdir().expect("temporary directory");
    for (case, planted, tests, tlc, failing, skipped) in cases {
        let dir = root.path().join(case);
        let bin = dir.join("bin");
        let logs = dir.join("planted");
        for path in [&bin, &logs, &dir.join("scripts"), &dir.join("formal/tla")] {
            std::fs::create_dir_all(path).expect("create case directory");
        }
        for file in [
            "scripts/run_proof_checks.sh",
            "scripts/main_watchdog.py",
            "scripts/run_model_check.sh",
            "scripts/count_matches.sh",
            "scripts/rch_ci_fallback.sh",
        ] {
            std::fs::copy(repo.join(file), dir.join(file)).expect("copy script");
        }
        let executable = |name: &str, body: &str| {
            let path = bin.join(name);
            std::fs::write(&path, body).expect("write stand-in");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("make stand-in executable");
        };
        executable("rch", STAND_IN_RCH);
        executable("lake", "#!/bin/sh\nexit 0\n");
        if let Some(exit) = tlc {
            executable(
                "tlc",
                &format!("#!/bin/sh\necho '7 distinct states found'\nexit {exit}\n"),
            );
        }
        let plant = |name: &str, (log, exit): (String, i32)| {
            std::fs::write(logs.join(format!("{name}.log")), log).expect("write planted log");
            std::fs::write(logs.join(format!("{name}.exit")), exit.to_string())
                .expect("write planted exit code");
        };
        plant(
            "v044",
            (
                "V044_CANCEL_COMPAT_NEGATIVE_RED\nV044_CANCEL_COMPAT_POSITIVE_GREEN\nV044_CANCEL_COMPAT_CASES=3\n"
                    .to_owned(),
                0,
            ),
        );
        plant(NATIVE, planted_test_log(NATIVE, &sentinels, 0));
        for lane in &lanes {
            let tests = if *lane == planted { tests } else { &passed[..] };
            let (mut log, exit) =
                planted_test_log(lane, tests, if lane.contains("::") { 900 } else { 0 });
            if lane.contains("::") || *lane == "obligation" {
                log = log.replace(&format!("tests/{lane}.rs"), "unittests src/lib.rs");
                // The name of a unit test is its path, and the filter selected it by that.
                for name in ["one", "two"] {
                    log = log.replace(&format!("test {name} "), &format!("test {lane}::{name} "));
                }
            }
            plant(lane, (log, exit));
        }

        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").expect("PATH is set")
        );
        let output = std::process::Command::new("bash")
            .arg(dir.join("scripts/run_proof_checks.sh"))
            .args(["--artifacts-dir", "out"])
            .env("PATH", path)
            .env("HOME", &dir)
            .env("PLANTED", &logs)
            .env("RCH_BIN", bin.join("rch"))
            .env_remove("TLA_TOOLS_JAR")
            .output()
            .expect("run the proof runner");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let manifest: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("out/manifest.json"))
                .unwrap_or_else(|err| panic!("{case}: {err}: {output:?}")),
        )
        .expect("manifest is JSON");
        assert_eq!(validate_manifest(&manifest), Vec::<String>::new(), "{case}");
        let checks = manifest["checks"].as_array().expect("checks");
        let with_status = |status: &str| -> Vec<&str> {
            checks
                .iter()
                .filter(|check| check["status"] == status)
                .filter_map(|check| check["name"].as_str())
                .collect()
        };
        assert_eq!(with_status("fail"), failing, "{case}: {stdout}");
        assert_eq!(with_status("skip"), skipped, "{case}: {stdout}");
        assert_eq!(
            output.status.code(),
            Some(i32::try_from(failing.len()).expect("small count")),
            "{case}: {stdout}"
        );
        assert_eq!(manifest["not_attempted"], serde_json::json!([]), "{case}");
        let counted = checks.iter().filter(|check| check.get("tests").is_some());
        assert_eq!(counted.count(), 12, "{case}: {manifest:#}");
    }
}

/// Validate a manifest JSON value against the expected schema.
fn validate_manifest(manifest: &Value) -> Vec<String> {
    let mut errors = Vec::new();

    // Required top-level fields
    let required_strings = [
        "version",
        "bead",
        "started_at",
        "finished_at",
        "git_sha",
        "git_branch",
        "status",
    ];
    for field in &required_strings {
        match manifest.get(field) {
            Some(Value::String(_)) => {}
            Some(other) => errors.push(format!("'{field}' should be string, got {other}")),
            None => errors.push(format!("missing required field '{field}'")),
        }
    }

    let required_numbers = ["total", "passed", "failed", "skipped"];
    for field in &required_numbers {
        match manifest.get(field) {
            Some(Value::Number(_)) => {}
            Some(other) => errors.push(format!("'{field}' should be number, got {other}")),
            None => errors.push(format!("missing required field '{field}'")),
        }
    }

    // Version must be semver-ish
    if let Some(Value::String(v)) = manifest.get("version") {
        let parts: Vec<&str> = v.split('.').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.parse::<u32>().is_err()) {
            errors.push(format!("'version' should be semver (got '{v}')"));
        }
    }

    // Status must be "pass" or "fail"
    if let Some(Value::String(s)) = manifest.get("status") {
        if s != "pass" && s != "fail" {
            errors.push(format!("'status' must be 'pass' or 'fail' (got '{s}')"));
        }
    }

    // Arithmetic consistency: total = passed + failed + skipped
    if let (Some(total), Some(passed), Some(failed), Some(skipped)) = (
        manifest.get("total").and_then(Value::as_u64),
        manifest.get("passed").and_then(Value::as_u64),
        manifest.get("failed").and_then(Value::as_u64),
        manifest.get("skipped").and_then(Value::as_u64),
    ) {
        if total != passed + failed + skipped {
            errors.push(format!(
                "total ({total}) != passed ({passed}) + failed ({failed}) + skipped ({skipped})"
            ));
        }
    }

    // Checks array
    match manifest.get("checks") {
        Some(Value::Array(checks)) => {
            if manifest.get("total").and_then(Value::as_u64) != Some(checks.len() as u64) {
                errors.push("total does not match checks array length".to_string());
            }
            for (field, status) in [("passed", "pass"), ("failed", "fail"), ("skipped", "skip")] {
                let count = checks
                    .iter()
                    .filter(|check| check.get("status").and_then(Value::as_str) == Some(status))
                    .count() as u64;
                if manifest.get(field).and_then(Value::as_u64) != Some(count) {
                    errors.push(format!("{field} does not match checks array statuses"));
                }
            }
            for (i, check) in checks.iter().enumerate() {
                let check_required_strings = ["name", "category", "status", "log"];
                for field in &check_required_strings {
                    match check.get(field) {
                        Some(Value::String(_)) => {}
                        Some(other) => errors.push(format!(
                            "checks[{i}].'{field}' should be string, got {other}"
                        )),
                        None => {
                            errors.push(format!("checks[{i}] missing required field '{field}'"));
                        }
                    }
                }

                // elapsed_s must be a number
                match check.get("elapsed_s") {
                    Some(Value::Number(_)) => {}
                    Some(other) => errors.push(format!(
                        "checks[{i}].'elapsed_s' should be number, got {other}"
                    )),
                    None => errors.push(format!("checks[{i}] missing required field 'elapsed_s'")),
                }

                // Check status values
                if let Some(Value::String(s)) = check.get("status") {
                    if s != "pass" && s != "fail" && s != "skip" {
                        errors.push(format!(
                            "checks[{i}].'status' must be pass/fail/skip (got '{s}')"
                        ));
                    }
                }
            }
        }
        Some(other) => errors.push(format!("'checks' should be array, got {other}")),
        None => errors.push("missing required field 'checks'".to_string()),
    }

    errors
}

#[test]
fn manifest_schema_valid_pass() {
    let manifest: Value = serde_json::from_str(
        r#"{
            "version": "1.0.0",
            "bead": "bd-2rhiq",
            "started_at": "2026-02-04T06:00:00Z",
            "finished_at": "2026-02-04T06:05:00Z",
            "git_sha": "abc1234",
            "git_branch": "main",
            "total": 3,
            "passed": 2,
            "failed": 0,
            "skipped": 1,
            "status": "pass",
            "checks": [
                {"name": "Certificate verification", "category": "rust-proofs", "status": "pass", "elapsed_s": 5, "log": "certificate_verification.log"},
                {"name": "Obligation formal checks", "category": "rust-proofs", "status": "pass", "elapsed_s": 3, "log": "obligation_formal_checks.log"},
                {"name": "Lean proof build", "category": "lean-proofs", "status": "skip", "elapsed_s": 0, "log": ""}
            ]
        }"#,
    )
    .expect("valid JSON");

    let errors = validate_manifest(&manifest);
    assert!(
        errors.is_empty(),
        "unexpected validation errors: {errors:?}"
    );
}

#[test]
fn manifest_schema_valid_fail() {
    let manifest: Value = serde_json::from_str(
        r#"{
            "version": "1.0.0",
            "bead": "bd-2rhiq",
            "started_at": "2026-02-04T06:00:00Z",
            "finished_at": "2026-02-04T06:05:00Z",
            "git_sha": "abc1234",
            "git_branch": "main",
            "total": 2,
            "passed": 1,
            "failed": 1,
            "skipped": 0,
            "status": "fail",
            "checks": [
                {"name": "Certificate verification", "category": "rust-proofs", "status": "pass", "elapsed_s": 5, "log": "certificate_verification.log"},
                {"name": "Lease semantics", "category": "integration-proofs", "status": "fail", "elapsed_s": 12, "log": "lease_semantics.log"}
            ]
        }"#,
    )
    .expect("valid JSON");

    let errors = validate_manifest(&manifest);
    assert!(
        errors.is_empty(),
        "unexpected validation errors: {errors:?}"
    );
}

#[test]
fn manifest_rejects_missing_fields() {
    let manifest: Value = serde_json::from_str(
        r#"{
            "version": "1.0.0",
            "total": 1,
            "passed": 1,
            "failed": 0,
            "skipped": 0,
            "status": "pass",
            "checks": []
        }"#,
    )
    .expect("valid JSON");

    let errors = validate_manifest(&manifest);
    assert!(
        !errors.is_empty(),
        "should have validation errors for missing fields"
    );
    assert!(errors.iter().any(|e| e.contains("bead")));
    assert!(errors.iter().any(|e| e.contains("started_at")));
    assert!(errors.iter().any(|e| e.contains("git_sha")));
}

#[test]
fn manifest_rejects_bad_arithmetic() {
    let manifest: Value = serde_json::from_str(
        r#"{
            "version": "1.0.0",
            "bead": "bd-test",
            "started_at": "2026-02-04T06:00:00Z",
            "finished_at": "2026-02-04T06:05:00Z",
            "git_sha": "abc1234",
            "git_branch": "main",
            "total": 5,
            "passed": 2,
            "failed": 1,
            "skipped": 0,
            "status": "fail",
            "checks": []
        }"#,
    )
    .expect("valid JSON");

    let errors = validate_manifest(&manifest);
    assert!(
        errors.iter().any(|e| e.contains("total")),
        "should detect arithmetic mismatch: {errors:?}"
    );
}

#[test]
fn manifest_rejects_omitted_skip_and_misclassified_counts() {
    let valid = serde_json::json!({
        "version": "1.0.0", "bead": "bd-test",
        "started_at": "2026-09-21T00:00:00Z", "finished_at": "2026-09-21T00:00:01Z",
        "git_sha": "abc1234", "git_branch": "main", "status": "pass",
        "total": 1, "passed": 0, "failed": 0, "skipped": 1,
        "checks": [{"name": "Lean proof build", "category": "lean-proofs",
                    "status": "skip", "elapsed_s": 0, "log": ""}]
    });
    assert!(validate_manifest(&valid).is_empty());

    // Arithmetic alone accepts both corruptions: the row census must disagree.
    let mut omitted = valid.clone();
    omitted["total"] = 0.into();
    omitted["skipped"] = 0.into();
    let errors = validate_manifest(&omitted);
    assert!(errors.iter().any(|error| error.contains("array length")));
    assert!(errors.iter().any(|error| error.contains("skipped")));

    let mut misclassified = valid;
    misclassified["passed"] = 1.into();
    misclassified["skipped"] = 0.into();
    let errors = validate_manifest(&misclassified);
    assert!(errors.iter().any(|error| error.contains("passed")));
    assert!(errors.iter().any(|error| error.contains("skipped")));
}

#[test]
fn manifest_rejects_invalid_status() {
    let manifest: Value = serde_json::from_str(
        r#"{
            "version": "1.0.0",
            "bead": "bd-test",
            "started_at": "2026-02-04T06:00:00Z",
            "finished_at": "2026-02-04T06:05:00Z",
            "git_sha": "abc1234",
            "git_branch": "main",
            "total": 1,
            "passed": 1,
            "failed": 0,
            "skipped": 0,
            "status": "maybe",
            "checks": [
                {"name": "test", "category": "cat", "status": "unknown", "elapsed_s": 1, "log": "test.log"}
            ]
        }"#,
    )
    .expect("valid JSON");

    let errors = validate_manifest(&manifest);
    assert!(
        errors.iter().any(|e| e.contains("'status' must be")),
        "should reject invalid status values: {errors:?}"
    );
}

#[test]
fn manifest_rejects_bad_version() {
    let manifest: Value = serde_json::from_str(
        r#"{
            "version": "1.0",
            "bead": "bd-test",
            "started_at": "2026-02-04T06:00:00Z",
            "finished_at": "2026-02-04T06:05:00Z",
            "git_sha": "abc1234",
            "git_branch": "main",
            "total": 0,
            "passed": 0,
            "failed": 0,
            "skipped": 0,
            "status": "pass",
            "checks": []
        }"#,
    )
    .expect("valid JSON");

    let errors = validate_manifest(&manifest);
    assert!(
        errors.iter().any(|e| e.contains("semver")),
        "should reject non-semver version: {errors:?}"
    );
}

/// Validate TLA+ model check result format.
#[test]
fn tla_result_schema_valid() {
    let result_path = std::path::Path::new("formal/tla/output/result.json");
    if !result_path.exists() {
        eprintln!(
            "TLA+ result not found at {}, skipping",
            result_path.display()
        );
        return;
    }

    let content = std::fs::read_to_string(result_path).expect("read TLA+ result");
    let result: Value = serde_json::from_str(&content).expect("valid JSON");

    // Required fields
    assert!(result.get("status").is_some(), "missing 'status'");
    assert!(result.get("spec").is_some(), "missing 'spec'");
    assert!(result.get("bead").is_some(), "missing 'bead'");
    assert!(
        result.get("invariants_checked").is_some(),
        "missing 'invariants_checked'"
    );

    let status = result["status"].as_str().unwrap();
    assert!(
        status == "pass" || status == "fail" || status == "skipped",
        "unexpected status: {status}"
    );

    if status == "pass" {
        assert!(
            result.get("violations").is_some(),
            "pass result should have 'violations'"
        );
        let violations = result["violations"].as_u64().unwrap();
        assert_eq!(violations, 0, "pass result should have 0 violations");
    }
}
