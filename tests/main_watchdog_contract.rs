//! Contract for `scripts/main_watchdog.py` (asupersync-bi2462.147).
//!
//! Drives the lane planner and `evaluate` mode with synthetic commits and raw
//! lane logs. Nothing runs through RCH, git or the tracker here: the point is
//! that the engine files exactly the right P0 payload for a planted red, never
//! re-files a known red, and never reads a lane as green without evidence.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const WEB_API: &str = "35050222+Dicklesworthstone@users.noreply.github.com";

fn sha(n: u8) -> String {
    format!("{n:02x}").repeat(20)
}

fn commit(n: u8, email: &str, subject: &str) -> Value {
    json!({
        "sha": sha(n),
        "author_name": "author",
        "author_email": email,
        "committed_at": "2026-09-23T00:00:00+00:00",
        "subject": subject,
        "message": subject,
        "paths": ["src/lib.rs"],
        "beads": [],
        "unsafe_paths": [],
    })
}

fn build_green() -> String {
    "  INFO rch::hook: Selected worker: hz3 at ubuntu@host\n    Finished `dev` profile [unoptimized] target(s) in 1m\n  Remote command finished: exit=0 in 60000ms\n".to_owned()
}

fn build_red(targets: &[&str]) -> String {
    let mut log = String::from("  INFO rch::hook: Selected worker: hz4 at ubuntu@host\n");
    for (index, target) in targets.iter().enumerate() {
        log.push_str(&format!(
            "tests/{target}.rs:{line}:5: error[E0599]: no method named `frob` found\n",
            line = 10 + index
        ));
        log.push_str(&format!(
            "error: could not compile `asupersync` (test \"{target}\") due to 1 previous error\n"
        ));
    }
    log.push_str("  Remote command finished: exit=101 in 60000ms\n");
    log
}

fn test_green(target: &str, passed: usize) -> String {
    format!(
        "     Running tests/{target}.rs (target/debug/deps/{target}-abc)\nrunning {passed} tests\ntest result: ok. {passed} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n  Remote command finished: exit=0 in 1000ms\n"
    )
}

fn lanes() -> Value {
    json!([
        {"id": "check-default", "kind": "build", "argv": ["cargo", "check", "--all-targets"]},
        {"id": "targeted-tests[default]", "kind": "test", "argv": ["cargo", "test", "--test", "alpha_native"],
         "expected_targets": ["alpha_native"]},
    ])
}

/// GH #91 / br-asupersync-bi2462.147: test/dev feature unification must not
/// replace a production library check or a real downstream path-dependency check.
#[test]
fn production_build_lanes_precede_feature_and_test_builds() {
    let probe = r#"
import importlib.util
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("main_watchdog", "scripts/main_watchdog.py")
watchdog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watchdog)

for jobs in (1, 3):
    for with_all_features in (False, True):
        for src_features in ([], ["tls"]):
            mapped = {
                "groups": {}, "lib_filters": [], "unmapped": [],
                "src_features": src_features, "env_gated": [], "crates": [],
            }
            with patch.object(watchdog, "targeted_tests", return_value=mapped), \
                 patch.object(watchdog, "git", side_effect=AssertionError("unexpected Git access")):
                lanes, unmapped = watchdog.build_lanes(
                    "0" * 40, ["src/trace/buffer.rs"], jobs, with_all_features
                )
            expected = [
                ("check-lib-default", ["cargo", "check", "-j", str(jobs), "-p", "asupersync",
                                       "--lib", "--message-format=short"]),
                ("check-downstream-default", ["cargo", "check", "-j", str(jobs),
                                              "--manifest-path", "tests/fixtures/downstream-consumer-proof/Cargo.toml",
                                              "--bin", "default_consumer", "--message-format=short"]),
            ]
            ids = [lane["id"] for lane in lanes]
            assert ids[:2] == [name for name, _ in expected], ids
            assert unmapped == []
            for lane, (name, argv) in zip(lanes[:2], expected):
                assert ids.count(name) == 1, ids
                assert lane["kind"] == "build", lane
                assert lane["argv"] == argv, lane
                assert lane["display_command"] == " ".join(argv), lane
            assert ids.index("check-default") >= 2, ids
            assert ("check-all-features" in ids) == with_all_features, ids
            assert ("check-features" in ids) == bool(src_features), ids
            # A binary's unit tests are filed under "lib".
            differential = [lane for lane in lanes if lane["id"] == "lab-differential"]
            assert [lane["expected_targets"] for lane in differential] == [["lib"]], ids
            assert differential[0]["argv"][-4:] == ["--bin", "asupersync", "--", "lab_differential"]

print("production build lane regression: 8 cases passed")
"#;
    let output = Command::new("python3")
        .arg("-c")
        .arg(probe)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("python3 must run the production build planner probe");
    assert!(
        output.status.success(),
        "production build planner probe failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "production build lane regression: 8 cases passed"
    );
}

fn evaluate(scenario: &Value) -> Value {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let path: PathBuf = std::env::temp_dir().join(format!(
        "main_watchdog_contract_{}_{}.json",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::write(
        &path,
        serde_json::to_vec(scenario).expect("serialize scenario"),
    )
    .expect("write scenario");
    let output = Command::new("python3")
        .arg("scripts/main_watchdog.py")
        .arg("evaluate")
        .arg("--scenario")
        .arg(&path)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("python3 must run the watchdog");
    assert!(
        output.status.success(),
        "watchdog evaluate failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("watchdog prints JSON")
}

fn receipt<'a>(result: &'a Value, lane: &str) -> &'a Value {
    result["receipts"]
        .as_array()
        .expect("receipts array")
        .iter()
        .find(|r| r["lane"] == lane)
        .unwrap_or_else(|| panic!("no receipt for {lane}: {result:#}"))
}

/// Tracker writes run as `br --no-db <args>` so they reach issues.jsonl even when the
/// checkout's beads.db is stale (87cd61b9d); returns `<args>`.
fn br_args(call: &[String]) -> &[String] {
    assert_eq!(
        call[..2],
        ["br", "--no-db"],
        "tracker write bypasses the DB: {call:?}"
    );
    &call[2..]
}

/// Five commits; the web/API commit 3 breaks `alpha_native`; the head is 5.
fn planted_red_scenario(state: Value, head_targets: &[&str]) -> Value {
    let commits = vec![
        commit(1, "dev@example.com", "one"),
        commit(2, "dev@example.com", "two"),
        commit(
            3,
            WEB_API,
            "three: Tests have NOT been compiled or executed",
        ),
        commit(4, "dev@example.com", "four"),
        commit(5, "dev@example.com", "five"),
    ];
    let mut check = serde_json::Map::new();
    for n in 1..=5u8 {
        let log = match n {
            1 | 2 => build_green(),
            5 => build_red(head_targets),
            _ => build_red(&["alpha_native"]),
        };
        check.insert(sha(n), json!({"log": log}));
    }
    json!({
        "plan": {"commits": commits, "lanes": lanes()},
        "state": state,
        "now": "2026-09-23T12:00:00+00:00",
        "lane_logs": {
            "check-default": check,
            "targeted-tests[default]": {sha(5): {"log": test_green("alpha_native", 3)}},
        },
    })
}

#[test]
fn planted_red_is_bisected_to_its_commit_and_files_one_p0() {
    let result = evaluate(&planted_red_scenario(
        json!({"known_reds": {}}),
        &["alpha_native"],
    ));
    let payloads = result["bead_payloads"].as_array().expect("payload array");
    assert_eq!(payloads.len(), 1, "exactly one new red: {result:#}");
    let payload = &payloads[0];
    let culprit = sha(3);
    let title = payload["title"].as_str().expect("title");
    assert!(
        title.starts_with(&format!(
            "[main-watchdog] RED check-default at {}",
            &culprit[..9]
        )),
        "{title}"
    );
    assert!(
        title.contains("asupersync (test \"alpha_native\")"),
        "{title}"
    );
    assert!(
        title.contains("error[E0599]"),
        "first error in title: {title}"
    );
    assert!(title.contains(WEB_API), "author identity in title: {title}");
    assert_eq!(payload["priority"], 0);
    assert_eq!(payload["type"], "bug");
    assert_eq!(payload["parent"], "asupersync-bi2462.147");
    assert_eq!(payload["culprit"], culprit);
    let description = payload["description"].as_str().expect("description");
    assert!(
        description.contains("GitHub web/API identity"),
        "{description}"
    );
    assert!(
        description.contains("declares not compiled/executed: True"),
        "{description}"
    );
    assert!(description.contains("Worker: hz4"), "{description}");
    assert!(
        description.contains("does not revert or"),
        "no auto-revert: {description}"
    );

    let check = receipt(&result, "check-default");
    assert_eq!(check["verdict"], "red");
    assert_eq!(check["culprit"], culprit);
    assert_eq!(check["culprit_exact"], true);
    let probes: Vec<&str> = check["bisect_probes"]
        .as_array()
        .expect("probes")
        .iter()
        .map(|p| p["sha"].as_str().expect("probe sha"))
        .collect();
    assert_eq!(
        probes,
        vec![sha(3).as_str(), sha(2).as_str()],
        "binary search path"
    );
    assert_eq!(
        receipt(&result, "targeted-tests[default]")["verdict"],
        "green"
    );
    assert!(
        result["state"].get("last_green").is_none(),
        "a red batch is not green"
    );
    assert_eq!(
        result["state"]["last_covered"],
        sha(5),
        "decisive lanes cover the batch"
    );
}

#[test]
fn red_already_present_at_the_batch_base_blames_no_commit() {
    let mut scenario = planted_red_scenario(json!({"known_reds": {}}), &["alpha_native"]);
    for n in 1..=5u8 {
        scenario["lane_logs"]["check-default"][sha(n)] =
            json!({"log": build_red(&["alpha_native"])});
    }
    let base = sha(0xee);
    scenario["plan"]["since"] = json!(base.clone());
    scenario["lane_logs"]["check-default"][base.clone()] =
        json!({"log": build_red(&["alpha_native"])});
    let result = evaluate(&scenario);
    let payloads = result["bead_payloads"].as_array().expect("array");
    assert_eq!(payloads.len(), 1, "{result:#}");
    assert!(
        payloads[0]["culprit"].is_null(),
        "pre-existing red names no culprit: {result:#}"
    );
    let title = payloads[0]["title"].as_str().expect("title");
    assert!(
        title.contains(&format!("already red at batch base {}", &base[..9])),
        "{title}"
    );
    let check = receipt(&result, "check-default");
    assert_eq!(check["pre_existing"], true);
    assert!(check["culprit"].is_null());

    // Green base: the first commit of the batch really is the culprit.
    scenario["lane_logs"]["check-default"][base] = json!({"log": build_green()});
    let result = evaluate(&scenario);
    assert_eq!(result["bead_payloads"][0]["culprit"], sha(1));
    assert_eq!(receipt(&result, "check-default")["culprit_exact"], true);
}

#[test]
fn known_red_is_not_refiled_but_a_new_target_is() {
    let known = json!({"known_reds": {"check-default": {
        "asupersync (test \"alpha_native\")": {"bead": "asupersync-known1", "culprit": sha(3)}
    }}});
    let same = evaluate(&planted_red_scenario(known.clone(), &["alpha_native"]));
    assert!(
        same["bead_payloads"].as_array().expect("array").is_empty(),
        "{same:#}"
    );
    assert_eq!(
        receipt(&same, "check-default")["still_red"]["asupersync (test \"alpha_native\")"],
        "asupersync-known1"
    );

    let grown = evaluate(&planted_red_scenario(
        known,
        &["alpha_native", "beta_native"],
    ));
    let payloads = grown["bead_payloads"].as_array().expect("array");
    assert_eq!(payloads.len(), 1, "only the new target is filed: {grown:#}");
    assert_eq!(
        payloads[0]["new_targets"],
        json!(["asupersync (test \"beta_native\")"])
    );
    // beta_native is red only at the head, so the bisect lands on commit 5.
    assert_eq!(payloads[0]["culprit"], sha(5));
}

#[test]
fn a_green_head_heals_known_reds() {
    let mut scenario = planted_red_scenario(
        json!({"known_reds": {"check-default": {"asupersync (test \"alpha_native\")": {"bead": "asupersync-known1"}}}}),
        &[],
    );
    scenario["lane_logs"]["check-default"][sha(5)] = json!({"log": build_green()});
    let result = evaluate(&scenario);
    assert_eq!(
        receipt(&result, "check-default")["healed"],
        json!(["asupersync (test \"alpha_native\")"])
    );
    assert!(result["state"]["known_reds"].get("check-default").is_none());
    assert_eq!(result["state"]["last_green"], sha(5));
}

#[test]
fn nothing_reads_green_without_evidence() {
    let head = sha(9);
    let one = |id: &str, kind: &str, expected: Value| json!({"id": id, "kind": kind, "argv": ["cargo"], "expected_targets": expected});
    let scenario = json!({
        "plan": {
            "commits": [commit(9, "dev@example.com", "nine")],
            "lanes": [
                one("admission", "build", json!([])),
                one("false-green", "build", json!([])),
                one("no-finished", "build", json!([])),
                one("zero-tests", "test", json!(["alpha_native"])),
                one("missing-target", "test", json!(["alpha_native", "gamma_native"])),
                one("client-143-after-remote-0", "build", json!([])),
            ],
        },
        "lane_logs": {
            "admission": {head.clone(): {"log": "[RCH] refusing local fallback ([RCH-I003] ...)\n", "client_exit": 103}},
            "false-green": {head.clone(): {"log": "RCH-E412 dependency preflight unknown source_entrypoint\n", "client_exit": 0}},
            "no-finished": {head.clone(): {"log": "  Remote command finished: exit=0 in 1ms\n"}},
            "zero-tests": {head.clone(): {"log": test_green("alpha_native", 0)}},
            "missing-target": {head.clone(): {"log": test_green("alpha_native", 2)}},
            "client-143-after-remote-0": {head.clone(): {"log": build_green(), "client_exit": 143}},
        },
    });
    let result = evaluate(&scenario);
    assert_eq!(receipt(&result, "admission")["verdict"], "deferred");
    for lane in ["false-green", "no-finished", "zero-tests", "missing-target"] {
        assert_eq!(
            receipt(&result, lane)["verdict"],
            "no-evidence",
            "{lane}: {result:#}"
        );
    }
    assert!(
        receipt(&result, "missing-target")["reason"]
            .as_str()
            .expect("reason")
            .contains("gamma_native")
    );
    // The remote result is authoritative when the client dies after it (E309 class).
    assert_eq!(
        receipt(&result, "client-143-after-remote-0")["verdict"],
        "green"
    );
    assert!(
        result["bead_payloads"]
            .as_array()
            .expect("array")
            .is_empty()
    );
    assert!(
        result["state"].get("last_covered").is_none(),
        "undecided lanes do not cover the batch"
    );
}

/// The worker killed rustc (out of memory); `before` is logged ahead of the kill.
fn compiler_killed(before: &str) -> String {
    format!(
        "  INFO rch::hook: Selected worker: vmi1149989 at ubuntu@host\n{before}error: could not compile `asupersync` (lib test)\n\nCaused by:\n  process didn't exit successfully: `/root/.rustup/toolchains/nightly-2026-08-31-x86_64-unknown-linux-gnu/bin/rustc --crate-name asupersync --edition=2024 src/lib.rs --test -C debuginfo=2` (signal: 9, SIGKILL: kill)\n  Remote command finished: exit=101 in 1363895ms\n"
    )
}

#[test]
fn a_dependency_preflight_refusal_is_no_evidence_not_a_retry() {
    // rch 2.1.0 refuses a base whose own Cargo manifests fail its preflight (RCH-E413),
    // on every attempt. Deferring it would retry a lane that can never run.
    let head = sha(9);
    let refusal = "  WARN rch::hook: Dependency preflight blocked remote execution [RCH-E413]: Clean-overlay requires selected Cargo inputs.\n[RCH] remote required; refusing local fallback (dependency preflight failed: policy_violation selected_cargo_sources)\n";
    let admission = "[RCH] remote required; refusing local fallback ([RCH-I001] requested worker set refused (selection error: queue_timeout))\n";
    let lane =
        |id: &str| json!({"id": id, "kind": "build", "argv": ["cargo"], "expected_targets": []});
    let scenario = json!({
        "plan": {
            "commits": [commit(9, "dev@example.com", "nine")],
            "lanes": [lane("preflight-refused"), lane("admission-refused")],
        },
        "lane_logs": {
            "preflight-refused": {head.clone(): {"log": refusal, "client_exit": 103}},
            "admission-refused": {head.clone(): {"log": admission, "client_exit": 103}},
        },
    });
    let result = evaluate(&scenario);
    let refused = receipt(&result, "preflight-refused");
    assert_eq!(refused["verdict"], "no-evidence", "{result:#}");
    assert!(
        refused["reason"]
            .as_str()
            .expect("reason")
            .contains("RCH-E413"),
        "{refused:#}"
    );
    // An ordinary admission refusal is still deferred for a later run.
    assert_eq!(
        receipt(&result, "admission-refused")["verdict"],
        "deferred",
        "{result:#}"
    );
}

#[test]
fn a_preflight_refused_head_moves_the_next_batch_past_it() {
    // The refusal repeats on every attempt, so a batch that keeps the same head never
    // covers anything again (09-27: stuck on 1d9799819 for a day).
    let head = sha(9);
    let refusal = "  WARN rch::hook: Dependency preflight blocked remote execution [RCH-E413]: Clean-overlay requires selected Cargo inputs.\n";
    let lane =
        json!({"id": "check-default", "kind": "build", "argv": ["cargo"], "expected_targets": []});
    let refused = evaluate(&json!({
        "plan": {"commits": [commit(9, "dev@example.com", "nine")], "lanes": [lane.clone()]},
        "lane_logs": {"check-default": {head.clone(): {"log": refusal, "client_exit": 103}}},
        "state": {"known_reds": {}, "last_covered": sha(8)},
    }));
    assert_eq!(
        refused["state"]["preflight_refused_head"], head,
        "{refused:#}"
    );
    assert_eq!(
        refused["state"]["last_covered"],
        sha(8),
        "nothing was covered: {refused:#}"
    );

    // The next batch runs a full batch past the refused head; without a refusal, or
    // once the refused head is already covered, it is the ordinary batch.
    let shas: Vec<String> = (1..=50).map(sha).collect();
    let refused_state = json!({"preflight_refused_head": sha(20)});
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"select_batch": [
            {"shas": shas, "max_batch": 20, "state": refused_state},
            {"shas": shas, "max_batch": 20, "state": {}},
            {"shas": shas[25..].to_vec(), "max_batch": 20, "state": refused_state},
        ]},
    }));
    let batches = probed["probe_results"]["select_batch"]
        .as_array()
        .expect("batches");
    assert_eq!(batches[0], json!(shas[..40]), "{probed:#}");
    assert_eq!(batches[1], json!(shas[..20]), "{probed:#}");
    assert_eq!(batches[2], json!(shas[25..45]), "{probed:#}");

    // A decisive head releases the refusal.
    let released = evaluate(&json!({
        "plan": {"commits": [commit(9, "dev@example.com", "nine")], "lanes": [lane]},
        "lane_logs": {"check-default": {head.clone(): {"log": build_green()}}},
        "state": {"known_reds": {}, "preflight_refused_head": sha(7)},
    }));
    assert!(
        released["state"].get("preflight_refused_head").is_none(),
        "{released:#}"
    );
    assert_eq!(released["state"]["last_covered"], head, "{released:#}");
}

/// Under clippy the kernel kills `clippy-driver <path>/rustc ...`. That OOM was
/// once read as red and bisected onto an innocent commit (bi2462.147.65).
#[test]
fn a_clippy_driver_killed_on_the_worker_is_undecided() {
    let head = sha(9);
    let log = "  INFO rch::hook: Selected worker: vmi1264463 at root@host\nerror: could not compile `asupersync` (lib test)\n\nCaused by:\n  process didn't exit successfully: `/root/.rustup/toolchains/nightly-2026-08-31-x86_64-unknown-linux-gnu/bin/clippy-driver /root/.rustup/toolchains/nightly-2026-08-31-x86_64-unknown-linux-gnu/bin/rustc --crate-name asupersync --edition=2024 src/lib.rs --test` (signal: 9, SIGKILL: kill)\n  Remote command finished: exit=101 in 1363895ms\n";
    let scenario = json!({
        "plan": {
            "commits": [commit(9, "dev@example.com", "nine")],
            "lanes": [{"id": "clippy-default", "kind": "build", "argv": ["cargo"], "expected_targets": []}],
        },
        "lane_logs": {"clippy-default": {head.clone(): {"log": log}}},
    });
    let result = evaluate(&scenario);
    let outcome = receipt(&result, "clippy-default");
    assert_eq!(outcome["verdict"], "no-evidence", "{result:#}");
    assert!(
        result["bead_payloads"]
            .as_array()
            .expect("array")
            .is_empty(),
        "a killed clippy-driver must never file a bead: {result:#}"
    );
}

#[test]
fn a_compiler_killed_on_the_worker_is_undecided_unless_a_real_failure_sits_beside_it() {
    let head = sha(9);
    let one = |id: &str, kind: &str| json!({"id": id, "kind": kind, "argv": ["cargo"], "expected_targets": []});
    let failed_test = "     Running tests/alpha_native.rs (target/debug/deps/alpha_native-abc)\nrunning 1 test\ntest boom ... FAILED\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n";
    let scenario = json!({
        "plan": {
            "commits": [commit(9, "dev@example.com", "nine")],
            "lanes": [
                one("killed-build", "build"),
                one("killed-test", "test"),
                one("killed-beside-real-error", "build"),
                one("killed-beside-failed-test", "test"),
                one("test-binary-killed", "test"),
            ],
        },
        "lane_logs": {
            "killed-build": {head.clone(): {"log": compiler_killed("")}},
            "killed-test": {head.clone(): {"log": compiler_killed("")}},
            "killed-beside-real-error": {head.clone(): {"log": compiler_killed(
                "src/lib.rs:10:5: error[E0599]: no method named `frob` found\n"
            )}},
            "killed-beside-failed-test": {head.clone(): {"log": compiler_killed(failed_test)}},
            "test-binary-killed": {head.clone(): {"log": "     Running tests/alpha_native.rs (target/debug/deps/alpha_native-abc)\nrunning 2 tests\nerror: test failed, to rerun pass `--test alpha_native`\n\nCaused by:\n  process didn't exit successfully: `/data/tmp/rch/x/target/debug/deps/alpha_native-abc` (signal: 9, SIGKILL: kill)\n  Remote command finished: exit=101 in 1000ms\n"}},
        },
    });
    let result = evaluate(&scenario);
    for lane in ["killed-build", "killed-test"] {
        let outcome = receipt(&result, lane);
        assert_eq!(outcome["verdict"], "no-evidence", "{lane}: {result:#}");
        assert!(
            outcome["reason"]
                .as_str()
                .expect("reason")
                .contains("signal 9"),
            "{lane}: {outcome:#}"
        );
    }
    // A real diagnostic, a failed test, or a killed test binary (which the code under
    // test can cause) is still red.
    for lane in [
        "killed-beside-real-error",
        "killed-beside-failed-test",
        "test-binary-killed",
    ] {
        assert_eq!(
            receipt(&result, lane)["verdict"],
            "red",
            "{lane}: {result:#}"
        );
    }
    let filed: Vec<&str> = result["bead_payloads"]
        .as_array()
        .expect("array")
        .iter()
        .filter_map(|payload| payload["lane"].as_str())
        .collect();
    assert!(
        !filed.contains(&"killed-build") && !filed.contains(&"killed-test"),
        "a killed compiler must never file a bead: {filed:?}"
    );
    assert!(
        result["state"].get("last_covered").is_none(),
        "an undecided lane does not cover the batch"
    );
}

/// A dependency build that failed because the worker lost its files (hz4, 2026-09-28:
/// the registry cache was pruned under running builds); `extra` is appended as is.
fn dependency_fault(extra: &str) -> String {
    format!(
        "  INFO rch::hook: Selected worker: hz4 at ubuntu@host\n   Compiling proptest v1.11.0\nerror: could not compile `proptest` (lib)\n\nCaused by:\n  could not execute process `rustc --crate-name proptest --edition=2021 /data/tmp/rch-cargo-cache-hz4/registry/src/index.crates.io-1949cf8c6b5b557f/proptest-1.11.0/src/lib.rs` (never executed)\n\nCaused by:\n  No such file or directory (os error 2)\n{extra}  Remote command finished: exit=101 in 182237ms\n"
    )
}

#[test]
fn a_dependency_the_worker_could_not_build_is_undecided_unless_a_workspace_crate_fails() {
    let head = sha(9);
    let one = |id: &str, kind: &str| json!({"id": id, "kind": kind, "argv": ["cargo"], "expected_targets": []});
    let missing_source = "  INFO rch::hook: Selected worker: hz4 at ubuntu@host\nerror[E0583]: file not found for module `scalar`\nerror: couldn't read `/data/tmp/rch-cargo-cache-hz4/registry/src/index.crates.io-1949cf8c6b5b557f/curve25519-dalek-4.1.3/src/../README.md`: No such file or directory (os error 2)\nerror: could not compile `curve25519-dalek` (lib) due to 10 previous errors\n  Remote command finished: exit=101 in 71717ms\n";
    // A dependency that fails on its own diagnostics can be caused by a manifest or
    // lockfile change in the commit under test.
    let dependency_error = "  INFO rch::hook: Selected worker: hz3 at ubuntu@host\nerror[E0277]: the trait bound `T: Send` is not satisfied\nerror: could not compile `serde` (lib) due to 1 previous error\n  Remote command finished: exit=101 in 1000ms\n";
    // The check-wasm32 lane on a worker without the rustup target: every crate fails
    // on a missing `core` before any code of this repository is reached.
    let missing_target = "  INFO rch::hook: Selected worker: hz2 at ubuntu@host\n    Checking cfg-if v1.0.4\nerror[E0463]: can't find crate for `core`\n  |\n  = note: the `wasm32-unknown-unknown` target may not be installed\n  = help: consider downloading the target with `rustup target add wasm32-unknown-unknown`\nerror: could not compile `cfg-if` (lib) due to 1 previous error\n  Remote command finished: exit=101 in 900ms\n";
    // The same fault under --message-format=short: rustc prints no note (check-wasm32 on
    // ovh-a, 2026-10-01: filed as the false P0 bi2462.147.71).
    let missing_target_short = "  INFO rch::hook: Selected worker: ovh-a at ubuntu@host\n    Checking cfg-if v1.0.5\nerror[E0463]: can't find crate for `core`\nerror: could not compile `cfg-if` (lib) due to 1 previous error\n    Checking typenum v1.20.1\nerror: could not compile `typenum` (lib) due to 1 previous error\n  Remote command finished: exit=101 in 900ms\n";
    // A dep-info fault can stop cargo before any crate reports `could not compile`
    // (hz4, 2026-09-29: filed as the false P0 bi2462.147.66).
    let dep_info_only = "  INFO rch::hook: Selected worker: hz4 at ubuntu@host\n   Compiling syn v2.0.119\nerror: could not parse/generate dep info at: /data/tmp/rch/asupersync/08eb264dca0e0e69/.rch-target-hz4-job-1/debug/build/syn/0f39f05953ee3969/out/syn-0f39f05953ee3969.d\n\nCaused by:\n  No such file or directory (os error 2)\n  Remote command finished: exit=101 in 7561ms\n";
    let scenario = json!({
        "plan": {
            "commits": [commit(9, "dev@example.com", "nine")],
            "lanes": [
                one("fault-build", "build"),
                one("fault-test", "test"),
                one("fault-missing-source", "build"),
                one("fault-missing-target", "build"),
                one("fault-missing-target-short", "build"),
                one("fault-dep-info-only", "test"),
                one("fault-beside-workspace-error", "build"),
                one("fault-beside-member-error", "build"),
                one("dependency-error", "build"),
            ],
        },
        "lane_logs": {
            "fault-build": {head.clone(): {"log": dependency_fault("")}},
            "fault-test": {head.clone(): {"log": dependency_fault("")}},
            "fault-missing-source": {head.clone(): {"log": missing_source}},
            "fault-missing-target": {head.clone(): {"log": missing_target}},
            "fault-missing-target-short": {head.clone(): {"log": missing_target_short}},
            "fault-dep-info-only": {head.clone(): {"log": dep_info_only}},
            "fault-beside-workspace-error": {head.clone(): {"log": dependency_fault(
                "src/lib.rs:10:5: error[E0599]: no method named `frob` found\nerror: could not compile `asupersync` (lib) due to 1 previous error\n"
            )}},
            // A workspace member whose package name is not asupersync-*: its local path
            // on the Checking line marks it as this repository's code.
            "fault-beside-member-error": {head.clone(): {"log": dependency_fault(
                "    Checking franken-kernel v0.1.0 (/data/tmp/rch/asupersync/0123abcd/franken_kernel)\nfranken_kernel/src/lib.rs:3:5: error[E0425]: cannot find value `x` in this scope\nerror: could not compile `franken-kernel` (lib) due to 1 previous error\n"
            )}},
            "dependency-error": {head.clone(): {"log": dependency_error}},
        },
    });
    let result = evaluate(&scenario);
    for lane in [
        "fault-build",
        "fault-test",
        "fault-missing-source",
        "fault-missing-target",
        "fault-missing-target-short",
        "fault-dep-info-only",
    ] {
        let outcome = receipt(&result, lane);
        assert_eq!(outcome["verdict"], "no-evidence", "{lane}: {result:#}");
        assert!(
            outcome["reason"]
                .as_str()
                .expect("reason")
                .contains("third-party dependency"),
            "{lane}: {outcome:#}"
        );
    }
    for lane in [
        "fault-beside-workspace-error",
        "fault-beside-member-error",
        "dependency-error",
    ] {
        assert_eq!(
            receipt(&result, lane)["verdict"],
            "red",
            "{lane}: {result:#}"
        );
    }
    let filed: Vec<&str> = result["bead_payloads"]
        .as_array()
        .expect("array")
        .iter()
        .filter_map(|payload| payload["lane"].as_str())
        .collect();
    for lane in [
        "fault-build",
        "fault-test",
        "fault-missing-source",
        "fault-missing-target",
        "fault-missing-target-short",
        "fault-dep-info-only",
    ] {
        assert!(
            !filed.contains(&lane),
            "a worker fault must never file a bead: {filed:?}"
        );
    }
    assert!(
        result["state"].get("last_covered").is_none(),
        "an undecided lane does not cover the batch"
    );
}

fn test_red(target: &str, test: &str) -> String {
    format!(
        "     Running tests/{target}.rs (target/debug/deps/{target}-abc)\nrunning 1 test\ntest {test} ... FAILED\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n  Remote command finished: exit=101 in 1000ms\n"
    )
}

#[test]
fn a_probe_where_the_red_test_did_not_compile_names_a_range_not_a_culprit() {
    // alpha_native's `boom` fails at the head. At commit 3 the target does not
    // compile, so its tests never ran there; commit 4 is the first where it
    // compiles (and fails). Reading commit 3 as clear would blame commit 4
    // exactly, the commit that merely made the test compile.
    let lane = json!({"id": "targeted-tests[default]", "kind": "test",
        "argv": ["cargo", "test", "--test", "alpha_native"], "expected_targets": ["alpha_native"]});
    let commits: Vec<Value> = (1..=5u8)
        .map(|n| commit(n, "dev@example.com", "change"))
        .collect();
    let mut logs = serde_json::Map::new();
    logs.insert(sha(3), json!({"log": build_red(&["alpha_native"])}));
    for n in [4u8, 5] {
        logs.insert(sha(n), json!({"log": test_red("alpha_native", "boom")}));
    }
    let result = evaluate(&json!({
        "plan": {"commits": commits, "lanes": [lane]},
        "state": {"known_reds": {}},
        "now": "2026-09-26T12:00:00+00:00",
        "lane_logs": {"targeted-tests[default]": logs},
    }));
    let outcome = receipt(&result, "targeted-tests[default]");
    assert_eq!(outcome["verdict"], "red", "{result:#}");
    assert_eq!(
        outcome["culprit_exact"], false,
        "an uncompiled probe decides nothing: {outcome:#}"
    );
    assert_ne!(outcome["culprit"], sha(4), "{outcome:#}");
    let probes = outcome["bisect_probes"].as_array().expect("probes");
    assert_eq!(probes.len(), 1, "the search stops at the undecided probe");
    assert_eq!(probes[0]["sha"], sha(3));
}

#[test]
fn predicates_match_real_phrasings_and_reject_look_alikes() {
    let scenario = json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {
            "declares_not_compiled": [
                "Tests have NOT been compiled or executed",
                "Rust/Cargo/RCH are unavailable; compilation and Rust tests have NOT run",
                "Rust compilation, rustfmt and runtime tests remain NOT RUN: rustc missing",
                "stopped before execution: rch not found, exit 127",
                "native compilation and test execution remain unverified because of shared load",
                "compilation, runtime tests and rustfmt are NOT RUN: rustc, Cargo, rustfmt absent",
                // Describing someone else's code is not a self-declaration.
                "Test targets that had never compiled were repaired",
                "authors lacked compile access (\"rch was not found (exit 127)\")",
                "ledger_recovery.rs (landed uncompiled in 8f08a9631) uses the nightly API",
                "Keep handler execution inside the branch",
                "recompiled cleanly on hz3",
                "the first version missed \"compilation, runtime tests and rustfmt are NOT RUN\"",
                "The first plan flagged the watchdog's own commit as declaring it was not compiled.",
            ],
            "known_ids": ["asupersync-bi2462.158", "asupersync-qoir1r"],
            "bead_ids": [
                "fix(macros): asupersync-macros race (br-asupersync-bi2462.158)",
                "see asupersync-qoir1r and asupersync-notreal1",
            ],
            "file_cfg_features": [
                "#![cfg(feature = \"tls\")]\nuse x;",
                "#![cfg(all(feature = \"tls\", feature = \"http3\", not(target_arch = \"wasm32\")))]",
                "#![cfg(not(target_arch = \"wasm32\"))]\n",
                "#![cfg(any(feature = \"a\", feature = \"b\"))]",
                // The multi-line form 23 test files use; a line regex saw no features here.
                "//! doc\n#![cfg(all(\n    feature = \"tls\",\n    feature = \"test-internals\",\n    not(target_arch = \"wasm32\")\n))]\nuse x;",
                "#![cfg(target_arch = \"wasm32\")]",
            ],
            "lib_filter_for": [
                "src/distributed/consensus/pbft.rs",
                "src/grpc/native_stream/mod.rs",
                "src/lib.rs",
                "src/bin/atp.rs",
                "tests/x.rs",
            ],
        },
    });
    let probes = &evaluate(&scenario)["probe_results"];
    assert_eq!(
        probes["declares_not_compiled"],
        json!([
            true, true, true, true, true, true, false, false, false, false, false, false, false
        ])
    );
    assert_eq!(
        probes["bead_ids"],
        json!([["asupersync-bi2462.158"], ["asupersync-qoir1r"]])
    );
    assert_eq!(
        probes["file_cfg_features"],
        json!([
            [["tls"], true],
            [["http3", "tls"], true],
            [[], true],
            [["a"], true],
            [["test-internals", "tls"], true],
            [[], false]
        ])
    );
    assert_eq!(
        probes["lib_filter_for"],
        json!([
            "distributed::consensus::pbft",
            "grpc::native_stream",
            null,
            null,
            null
        ])
    );
}

/// A changed `src/` file is checked with the features its module chain needs, under
/// the module path it really has. Line-based mapping ran feature-gated modules
/// without their feature, so their tests compiled to nothing and still read green.
#[test]
fn feature_gated_modules_map_to_their_features_and_real_module_paths() {
    let sources = json!({
        "src/lib.rs": "//! crate\n#![allow(dead_code)]\npub mod plain;\n#[cfg(any(feature = \"mysql\", feature = \"postgres\"))]\npub mod database;\n#[cfg(all(\n    feature = \"tls\",\n    not(target_arch = \"wasm32\")\n))]\n// a comment between the attribute and the item\npub mod tls;\n#[cfg(target_arch = \"wasm32\")]\npub mod wasm_only;\n",
        "src/plain.rs": "#[cfg(test)]\n#[path = \"plain_tests.rs\"]\nmod tests;\n",
        "src/plain_tests.rs": "",
        "src/database/mod.rs": "#[cfg(feature = \"postgres\")]\npub mod postgres;\n",
        "src/database/postgres.rs": "#[cfg(test)]\ninclude!(\"postgres_tests.rs\");\n",
        "src/database/postgres_tests.rs": "",
        "src/tls.rs": "pub mod types;\n",
        "src/tls/types.rs": "",
        "src/wasm_only.rs": "",
        "src/orphan.rs": "",
    });
    let scenario = json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {
            "defaults": ["proc-macros"],
            "cfg_requirement": [
                "feature = \"tls\"",
                "all(feature = \"tls\", not(target_arch = \"wasm32\"))",
                "feature = \"proc-macros\"",
                "not(feature = \"proc-macros\")",
                "any(feature = \"mysql\", feature = \"postgres\")",
                "target_os = \"windows\"",
                "all(unix, test)",
                "panic = \"abort\"",
                "all(feature = \"a\"",
            ],
            "module_tree": {"sources": sources, "roots": ["src/lib.rs"]},
        },
    });
    let probes = &evaluate(&scenario)["probe_results"];
    assert_eq!(
        probes["cfg_requirement"],
        json!([
            ["tls"],
            ["tls"],
            [],
            "never",
            ["mysql"],
            "never",
            [],
            null,
            null
        ])
    );
    assert_eq!(
        probes["module_tree"],
        json!({
            "src/lib.rs": ["", []],
            "src/plain.rs": ["plain", []],
            "src/plain_tests.rs": ["plain::tests", []],
            "src/database/mod.rs": ["database", ["mysql"]],
            // Not mysql+postgres: the `any` on `database` is resolved against the whole chain.
            "src/database/postgres.rs": ["database::postgres", ["postgres"]],
            "src/database/postgres_tests.rs": ["database::postgres", ["postgres"]],
            "src/tls.rs": ["tls", ["tls"]],
            "src/tls/types.rs": ["tls::types", ["tls"]],
            "src/wasm_only.rs": ["wasm_only", "never"],
        }),
        "src/orphan.rs is absent: nothing compiles it"
    );
}

/// A gated module that is written out inside a file counts like one with a file of its
/// own. Without that, a change of the io_uring reactor was tested against the stub that
/// stands next to it, and read green (br-asupersync-46kfli).
#[test]
fn a_touched_file_brings_the_features_of_the_gated_modules_inside_it() {
    let probe = r#"
import importlib.util
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("main_watchdog", "scripts/main_watchdog.py")
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)

sources = {
    "src/lib.rs": "pub mod reactor;\npub mod plain;\n#[cfg(any(feature = \"mysql\", feature = \"sqlite\"))]\npub mod database;\n",
    "src/reactor.rs": '''#[cfg(all(target_os = "linux", feature = "io-uring"))]
mod imp {
    #[test]
    fn real() {}
}
#[cfg(not(all(target_os = "linux", feature = "io-uring")))]
mod imp {
    #[cfg(feature = "nested")]
    mod indented {}
}
''',
    "src/plain.rs": '''#[cfg(test)]
mod tests {
    #[test]
    fn plain() {}
}
#[cfg(feature = "proc-macros")]
mod a_default_feature {}
#[cfg(all(feature = "metrics", windows))]
mod elsewhere {}
#[cfg(feature = "loom-tests")]
mod never_in_a_batch {}
// #[cfg(feature = "only-a-comment")]
mod ungated {}
''',
    "src/database.rs": '''#[cfg(feature = "sqlite")]
mod sqlite {
    #[test]
    fn stored() {}
}
''',
}
defaults = frozenset({"proc-macros"})
tree = w.module_tree(sources, {"src/lib.rs": w.TRUE}, defaults)
wanted = {
    "src/reactor.rs": ["io-uring"],
    "src/plain.rs": [],
    "src/database.rs": ["mysql", "sqlite"],
}
with patch.object(w, "test_layout_at", return_value=(defaults, {}, {}, frozenset())), \
     patch.object(w, "sources_at", return_value=(sources, tree)), \
     patch.object(w, "git", side_effect=AssertionError("unexpected Git access")):
    for path, features in wanted.items():
        mapped = w.targeted_tests("0" * 40, [path])
        assert mapped["src_features"] == features, (path, mapped)
    lanes = {lane["id"]: lane for lane in w.build_lanes("0" * 40, ["src/reactor.rs"], 1, False)[0]}
for name in ("check-features", "clippy-features", "targeted-lib"):
    argv = lanes[name]["argv"]
    assert argv[argv.index("--features") + 1] == "io-uring", lanes[name]
assert lanes["targeted-lib"]["lib_filters"] == ["reactor"], lanes["targeted-lib"]
print("inline gated modules: 3 files and 3 lanes passed")
"#;
    let output = Command::new("python3")
        .arg("-c")
        .arg(probe)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("python3 must run the planner probe");
    assert!(
        output.status.success(),
        "planner probe failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "inline gated modules: 3 files and 3 lanes passed"
    );
}

#[test]
fn parallel_head_lanes_change_nothing_but_wall_clock() {
    let serial = evaluate(&planted_red_scenario(
        json!({"known_reds": {}}),
        &["alpha_native"],
    ));
    let mut scenario = planted_red_scenario(json!({"known_reds": {}}), &["alpha_native"]);
    scenario["parallel"] = json!(4);
    let parallel = evaluate(&scenario);
    for key in ["receipts", "bead_payloads", "state", "notes"] {
        assert_eq!(serial[key], parallel[key], "{key} differs under --parallel");
    }
    assert_eq!(receipt(&parallel, "check-default")["culprit"], sha(3));
}

#[test]
fn a_lib_filter_that_ran_no_test_is_reported_not_hidden() {
    let lane = json!({
        "id": "targeted-lib", "kind": "test", "argv": ["cargo", "test", "--lib"],
        "expected_targets": [], "lib_filters": ["database::postgres", "trace::capture"],
    });
    let log = "     Running unittests src/lib.rs (target/debug/deps/asupersync-abc)\nrunning 2 tests\ntest trace::capture::tests::records_poll ... ok\ntest trace::capture::tests::records_wake ... ok\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 900 filtered out; finished in 0.01s\n  Remote command finished: exit=0 in 1000ms\n";
    let scenario = json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": [lane]},
        "lane_logs": {"targeted-lib": {sha(1): {"log": log}}},
    });
    let lib = receipt(&evaluate(&scenario), "targeted-lib").clone();
    assert_eq!(lib["verdict"], "green", "{lib:#}");
    assert_eq!(lib["unexercised_filters"], json!(["database::postgres"]));
}

fn target_header(target: &str) -> String {
    if target == "lib" {
        return "     Running unittests src/lib.rs (target/debug/deps/asupersync-abc)\n".to_owned();
    }
    format!("     Running tests/{target}.rs (target/debug/deps/{target}-abc)\n")
}

/// The block one test binary prints, without cargo's header.
fn libtest_block(passed: usize, ignored: usize, filtered: usize) -> String {
    format!(
        "running {} tests\ntest result: ok. {passed} passed; 0 failed; {ignored} ignored; 0 measured; {filtered} filtered out; finished in 0.01s\n",
        passed + ignored
    )
}

const REMOTE_OK: &str = "  Remote command finished: exit=0 in 1000ms\n";

/// Cargo exits 0 for a target whose code is compiled out, whose tests are all ignored or
/// filtered out, and for output that stops early. The lane was still green when a target
/// beside it passed a test (asupersync-bi2462.184).
#[test]
fn a_target_that_ran_no_test_is_not_covered_by_a_green_neighbour() {
    let alpha = target_header("alpha_native") + &libtest_block(2, 0, 0);
    let beta = target_header("beta_native");
    // A test that starts its own binary prints a whole run inside the outer one.
    let inner = libtest_block(1, 0, 2);
    let around_inner =
        libtest_block(3, 0, 0).replace("test result", &(inner.clone() + "test result"));
    let cases = [
        (
            "a-run-inside-a-test",
            alpha.clone() + &beta + &around_inner,
            "green",
            json!([]),
            "every expected target passed a test",
        ),
        (
            "cut-off-after-the-inner-run",
            alpha.clone() + &beta + "running 3 tests\n" + &inner,
            "no-evidence",
            json!([]),
            "the log does not say which target ran no test",
        ),
        (
            "both-ran",
            alpha.clone() + &beta + &libtest_block(3, 1, 0),
            "green",
            json!([]),
            "every expected target passed a test",
        ),
        (
            "compiled-out",
            alpha.clone() + &beta + &libtest_block(0, 0, 0),
            "no-evidence",
            json!(["beta_native"]),
            "beta_native (0 selected, 0 ignored)",
        ),
        (
            "all-ignored",
            alpha.clone() + &beta + &libtest_block(0, 4, 0),
            "no-evidence",
            json!(["beta_native"]),
            "beta_native (4 selected, 4 ignored)",
        ),
        (
            "all-filtered",
            alpha.clone() + &beta + &libtest_block(0, 0, 7),
            "no-evidence",
            json!(["beta_native"]),
            "beta_native (0 selected, 0 ignored)",
        ),
        (
            "cut-off",
            alpha.clone() + &beta + "running 3 tests\ntest one ... ok\n",
            "no-evidence",
            json!([]),
            "the output ends before the test summary of: beta_native",
        ),
        // RCH delivers cargo's stderr after the tests' stdout.
        (
            "headers-last",
            libtest_block(2, 0, 0)
                + &libtest_block(0, 0, 0)
                + &target_header("alpha_native")
                + &beta,
            "no-evidence",
            json!(["beta_native"]),
            "beta_native (0 selected, 0 ignored)",
        ),
        // A test that starts a test binary adds a block: three for two binaries.
        (
            "one-block-too-many",
            alpha + &libtest_block(1, 0, 0) + &beta + &libtest_block(0, 0, 0),
            "no-evidence",
            json!([]),
            "the log does not say which target ran no test",
        ),
    ];
    for (name, log, verdict, not_run, reason) in cases {
        let lane = json!({
            "id": "targeted-tests[default]", "kind": "test", "argv": ["cargo", "test"],
            "expected_targets": ["alpha_native", "beta_native"],
        });
        let result = evaluate(&json!({
            "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": [lane]},
            "lane_logs": {"targeted-tests[default]": {sha(1): {"log": log + REMOTE_OK}}},
        }));
        let row = receipt(&result, "targeted-tests[default]");
        assert_eq!(row["verdict"], verdict, "{name}: {row:#}");
        assert_eq!(row["not_run"], not_run, "{name}: {row:#}");
        assert!(
            row["reason"].as_str().is_some_and(|r| r.contains(reason)),
            "{name}: {row:#}"
        );
        let last_green = result["state"].get("last_green").and_then(Value::as_str);
        assert_eq!(
            last_green,
            (verdict == "green").then(|| sha(1)).as_deref(),
            "{name}: {result:#}"
        );
    }
}

/// A red stays open until a run executes that very test: not while its target is empty, not
/// once it is `#[ignore]`d, and not through unit tests a lane's filter left out.
#[test]
fn a_red_is_healed_only_by_a_run_of_its_own_test() {
    let healed = |targets: Value, filters: Value, red: &str, log: String| {
        let lane = json!({
            "id": "targeted", "kind": "test", "argv": ["cargo", "test"],
            "expected_targets": targets, "lib_filters": filters,
        });
        let result = evaluate(&json!({
            "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": [lane]},
            "state": {"known_reds": {"targeted": {red: {"bead": "asupersync-known1"}}}},
            "lane_logs": {"targeted": {sha(1): {"log": log + REMOTE_OK}}},
        }));
        let healed = receipt(&result, "targeted")["healed"]
            .as_array()
            .is_some_and(|keys| keys.iter().any(|key| key == red));
        let still_known = result["state"]["known_reds"]["targeted"].get(red).is_some();
        assert_ne!(healed, still_known, "{red}: {result:#}");
        healed
    };
    let alpha = target_header("alpha_native") + &libtest_block(2, 0, 0);
    let ignored = target_header("alpha_native")
        + "running 2 tests\ntest pins ... ignored, flaky\ntest other ... ok\ntest result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n";
    let net_only = target_header("lib")
        + "running 1 test\ntest net::tests::pins ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 900 filtered out; finished in 0.01s\n";

    let one = json!(["alpha_native"]);
    assert!(healed(
        one.clone(),
        json!([]),
        "alpha_native::pins",
        alpha.clone()
    ));
    assert!(!healed(one, json!([]), "alpha_native::pins", ignored));
    assert!(!healed(
        json!(["alpha_native", "beta_native"]),
        json!([]),
        "beta_native::pins",
        alpha + &target_header("beta_native") + &libtest_block(0, 0, 0)
    ));
    assert!(healed(
        json!([]),
        json!(["net"]),
        "lib::net::tests::pins",
        net_only.clone()
    ));
    assert!(!healed(
        json!([]),
        json!(["net"]),
        "lib::sync::tests::pins",
        net_only
    ));
}

/// The rotation recorded a target green when all its tests were ignored, and healed a red
/// by switching its test off.
#[test]
fn rotation_records_no_result_for_a_target_that_ran_no_test() {
    let red = target_header("alpha")
        + "running 1 test\ntest pins ... FAILED\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n";
    let switched_off = target_header("alpha")
        + "running 2 tests\ntest pins ... ignored\ntest other ... ok\ntest result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n";
    let beta_ignored = target_header("beta") + &libtest_block(0, 2, 0);
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"rotation": [{
            "root_paths": ["tests/alpha.rs", "tests/beta.rs"],
            "registry": {},
            "count": 2,
            "runs": [
                {"sha": "a1", "log": red + &beta_ignored + "  Remote command finished: exit=101 in 1ms\n",
                 "client_exit": 101, "file_as": "asupersync-rot1"},
                {"sha": "a2", "log": switched_off + &beta_ignored + REMOTE_OK},
            ],
        }]},
    }));
    let rounds = &probed["probe_results"]["rotation"][0]["rounds"];
    assert_eq!(rounds[0]["new_red"], json!(["alpha"]), "{probed:#}");
    assert_eq!(rounds[1]["healed"], json!([]), "{probed:#}");
    for round in 0..2 {
        assert_eq!(
            rounds[round]["results"]["alpha"],
            json!(["red", "asupersync-rot1"]),
            "{probed:#}"
        );
        assert!(
            rounds[round]["results"]["beta"]
                .as_array()
                .is_none_or(|result| result[0].is_null()),
            "{probed:#}"
        );
    }
}

/// `tests-ran` is what a gate script asks about the log of the one command it ran
/// (`scripts/run_proof_checks.sh`). Its exit code decides, its JSON line names the target.
#[test]
fn a_gate_script_passes_only_when_every_named_target_ran_all_its_tests() {
    let alpha = |passed, ignored, filtered| {
        target_header("alpha_native") + &libtest_block(passed, ignored, filtered) + REMOTE_OK
    };
    // For unit tests the names count too: each filter must have passed a test of its own.
    let names = ["a", "b", "c", "d", "e"].map(|name| format!("test net::{name} ... ok\n"));
    let lib = target_header("lib")
        + &libtest_block(5, 0, 900).replace("test result", &(names.concat() + "test result"))
        + REMOTE_OK;
    let no_target =
        "error: no test target named `alpha_native`\n  Remote command finished: exit=101 in 1ms\n";
    let named = ["--target", "alpha_native"];
    let cases: [(&str, String, &str, Vec<&str>, Option<&str>); 12] = [
        ("ran", alpha(3, 0, 0), "0", named.to_vec(), None),
        (
            "empty",
            alpha(0, 0, 0),
            "0",
            named.to_vec(),
            Some("zero tests passed"),
        ),
        (
            "missing",
            no_target.to_owned(),
            "101",
            named.to_vec(),
            Some("no target `alpha_native`"),
        ),
        (
            "undeclared-ignore",
            alpha(3, 1, 0),
            "0",
            named.to_vec(),
            Some("1 tests ignored, 0 declared"),
        ),
        (
            "declared-ignore",
            alpha(3, 1, 0),
            "0",
            [&named[..], &["--ignored", "alpha_native=1"]].concat(),
            None,
        ),
        (
            "stale-declaration",
            alpha(4, 0, 0),
            "0",
            [&named[..], &["--ignored", "alpha_native=1"]].concat(),
            Some("0 tests ignored, 1 declared"),
        ),
        (
            "undeclared-filter",
            alpha(3, 0, 2),
            "0",
            named.to_vec(),
            Some("2 tests filtered out"),
        ),
        (
            "filtered-lib",
            lib.clone(),
            "0",
            vec!["--target", "lib", "--filter", "net"],
            None,
        ),
        (
            "filter-without-a-test",
            lib.clone(),
            "0",
            vec!["--target", "lib", "--filter", "fs"],
            Some("fs: no test matches"),
        ),
        (
            "caller-failed",
            alpha(3, 0, 0),
            "1",
            named.to_vec(),
            Some("the caller saw exit 1"),
        ),
        (
            "second-target-missing",
            alpha(3, 0, 0),
            "0",
            vec!["--target", "alpha_native", "--target", "beta_native"],
            Some("beta_native"),
        ),
        (
            "local-fallback",
            lib.replace(REMOTE_OK, "[RCH] local (no worker)\n"),
            "0",
            vec!["--target", "lib", "--filter", "net"],
            Some(""),
        ),
    ];
    for (name, log, exit, args, complaint) in cases {
        let path = std::env::temp_dir().join(format!(
            "main_watchdog_tests_ran_{}_{name}.log",
            std::process::id()
        ));
        std::fs::write(&path, log).expect("write the planted log");
        let output = Command::new("python3")
            .args([
                "scripts/main_watchdog.py",
                "tests-ran",
                "--exit-code",
                exit,
                "--log",
            ])
            .arg(&path)
            .args(args)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("python3 must run the watchdog");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
            panic!("{name}: {err}: {}", String::from_utf8_lossy(&output.stderr))
        });
        assert_eq!(
            output.status.success(),
            complaint.is_none(),
            "{name}: {report:#}"
        );
        assert_eq!(
            report["verdict"],
            if complaint.is_none() { "pass" } else { "fail" },
            "{name}: {report:#}"
        );
        assert!(
            report["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains(complaint.unwrap_or_default())),
            "{name}: {report:#}"
        );
    }
}

/// A changed test file without a test for a plain `cargo test` is reported as unmapped, not
/// run as a target that can never be green.
#[test]
fn the_planner_names_test_files_that_have_nothing_to_run() {
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"nothing_to_run": [
            "//! Moved to `db_pool.rs`.\n\n",
            "#[test]\n#[ignore = \"needs a server\"]\nfn a() {}\n\n#[tokio::test]\n#[ignore]\nasync fn b() {}\n",
            "#[test]\n#[ignore]\nfn a() {}\n\n#[test]\nfn b() {}\n",
            "mod cases;\n",
        ]},
    }));
    let reasons = &probed["probe_results"]["nothing_to_run"];
    assert_eq!(reasons[0], "it holds no code", "{reasons:#}");
    assert!(
        reasons[1].as_str().is_some_and(|r| r.contains("ignored")),
        "{reasons:#}"
    );
    assert_eq!(reasons[2], Value::Null, "{reasons:#}");
    assert_eq!(reasons[3], Value::Null, "{reasons:#}");
}

/// A quick rch transport failure (RCH-E1xx, no remote result) is retried; on 10-12 a
/// 20 s SSH timeout on hz4 left a run's check-features lane without evidence, which kept
/// the whole batch uncovered. A long timeout, a remote result, an admission refusal (its
/// own retry), a dependency preflight refusal or a success is not a transport retry.
#[test]
fn a_quick_rch_transport_failure_is_retried_and_nothing_else_is() {
    let ssh = "  WARN rch::hook: Remote execution failed on hz4; refusing local fallback: SSH command timed out after 20s\n[RCH] remote hz4 failed [RCH-E104] SSH command timed out (no local fallback)\n";
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"rch_transport_retryable": [
            {"text": ssh, "code": 1, "elapsed": 32.0},
            {"text": "[RCH] remote vmi1153651 failed [RCH-E104] SSH command timed out after 10800s\n", "code": 1, "elapsed": 10_801.0},
            {"text": format!("{ssh}  Remote command finished: exit=101 in 9000ms\n"), "code": 101, "elapsed": 40.0},
            {"text": "[RCH] no admissible workers [RCH-I001]\n", "code": 103, "elapsed": 5.0},
            {"text": "[RCH] dependency preflight refused [RCH-E413]\n", "code": 1, "elapsed": 3.0},
            {"text": "  Remote command finished: exit=0 in 1000ms\n", "code": 0, "elapsed": 9.0},
        ]},
    }));
    assert_eq!(
        probed["probe_results"]["rch_transport_retryable"],
        json!([true, false, false, false, false, false]),
        "{probed:#}"
    );
}

/// A worker fault where only third-party crates failed is retried like a transport
/// failure (rch_run); on 10-12 hz2 could not execute rustc for any dependency. A fault
/// beside a failing crate of this repository is a real red and is not retried.
#[test]
fn a_worker_fault_is_recognised_only_when_no_crate_of_this_repository_failed() {
    let no_rustc = "error: could not compile `tinystr` (lib)\n\nCaused by:\n  could not execute process `rustc --crate-name tinystr --edition=2021 /data/tmp/rch-cargo-cache-hz2/registry/src/x/tinystr-0.8.4/src/lib.rs` (never executed)\n\nCaused by:\n  No such file or directory (os error 2)\n  Remote command finished: exit=101 in 60000ms\n";
    let ours = format!(
        "   Compiling asupersync v0.6.0 (/data/tmp/rch/asupersync/x)\n{no_rustc}error[E0599]: no method named `frob` found\nerror: could not compile `asupersync` (lib)\n"
    );
    let user = "   Compiling asupersync v0.6.0 (/data/tmp/rch/asupersync/x)\nerror[E0599]: no method named `frob` found\nerror: could not compile `asupersync` (lib)\n  Remote command finished: exit=101 in 60000ms\n";
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"is_worker_fault": [no_rustc, ours, user]},
    }));
    assert_eq!(
        probed["probe_results"]["is_worker_fault"],
        json!([true, false, false]),
        "{probed:#}"
    );
}

/// A lane the worker left undecided is retried once on other workers (rch_run): rustc
/// killed for memory, or a run whose completion rch could not confirm. One such lane per
/// run kept `last_covered` at 8f72be32a from 10-10 to 10-13. A real red, an admission
/// refusal, a dependency preflight refusal or a green is not retried this way.
#[test]
fn only_a_lane_the_worker_left_undecided_is_retried_on_other_workers() {
    let oom = "  INFO rch::hook: Selected worker: vmi1152480 at ubuntu@host\nerror: could not compile `asupersync` (lib)\n\nCaused by:\n  process didn't exit successfully: `/home/u/.rustup/toolchains/x/bin/rustc --crate-name asupersync --edition=2024 src/lib.rs` (signal: 9, SIGKILL: kill)\n  Remote command finished: exit=101 in 60000ms\n";
    let unconfirmed = "  INFO rch::hook: Selected worker: hz4 at ubuntu@host\n     Running tests/alpha_native.rs (target/debug/deps/alpha_native-abc)\nrunning 3 tests\ntest result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n  WARN rch::hook: Remote completion unconfirmed; retaining build 1 ownership\n[RCH] remote hz4 completion unconfirmed; ownership retained for recovery (no local fallback)\n";
    let lanes = lanes();
    let (build, test) = (&lanes[0], &lanes[1]);
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"worker_side_no_evidence": [
            {"text": oom, "code": 101, "lane": build},
            {"text": unconfirmed, "code": 1, "lane": test},
            {"text": build_red(&["alpha_native"]), "code": 101, "lane": build},
            {"text": "[RCH] no admissible workers [RCH-I001]\n", "code": 103, "lane": build},
            {"text": "[RCH] dependency preflight refused [RCH-E413]\n", "code": 1, "lane": build},
            {"text": build_green(), "code": 0, "lane": build},
        ]},
    }));
    assert_eq!(
        probed["probe_results"]["worker_side_no_evidence"],
        json!([true, true, false, false, false, false]),
        "{probed:#}"
    );
}

/// A full worker disk proves nothing, whichever crate it hit, and is retried like the
/// other worker faults. On 10-13 hz4 ran out of space while compiling the conformance
/// test at 7816ce34f; that compile error was read as a red and bisected for hours.
/// The new zstd workspace crate's name is not a bead id.
#[test]
fn a_full_worker_disk_is_undecided_and_retried() {
    let enospc = "  INFO rch::hook: Selected worker: hz4 at ubuntu@host\nerror: couldn't create a temp dir: No space left on device (os error 28) at path \"/data/tmp/rch/asupersync/x/.rch-target/debug/build/asupersync/f77/rustcXYZ\"\nerror: could not compile `asupersync` (test \"conformance\") due to 1 previous error\n  Remote command finished: exit=101 in 60000ms\n";
    let lanes = lanes();
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {
            "worker_side_no_evidence": [
                {"text": enospc, "code": 101, "lane": &lanes[1]},
                {"text": enospc, "code": 101, "lane": &lanes[0]},
            ],
            "bead_ids": ["feat(zstd): new workspace crate asupersync-zstd (br-asupersync-t1fblr.3)"],
        },
    }));
    assert_eq!(
        probed["probe_results"]["worker_side_no_evidence"],
        json!([true, true]),
        "{probed:#}"
    );
    assert_eq!(
        probed["probe_results"]["bead_ids"],
        json!([["asupersync-t1fblr.3"]]),
        "{probed:#}"
    );
}

/// A change to the zstd codec or its fuzz targets checks the fuzz/zstd workspace, which
/// is a workspace of its own that check-fuzz never builds (br-asupersync-t1fblr.11).
#[test]
fn a_zstd_change_checks_its_fuzz_workspace() {
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"zstd_fuzz_lanes": [
            {"paths": ["asupersync-zstd/src/frame.rs"], "jobs": 1},
            {"paths": ["src/lib.rs", "fuzz/zstd/fuzz_targets/zstd_roundtrip.rs"], "jobs": 2},
            {"paths": ["src/lib.rs", "fuzz/fuzz_targets/x509_der_residue.rs"], "jobs": 1},
        ]},
    }));
    let cases = probed["probe_results"]["zstd_fuzz_lanes"]
        .as_array()
        .expect("zstd_fuzz_lanes probe");
    assert_eq!(
        cases[0],
        json!([{
            "id": "check-fuzz-zstd",
            "kind": "build",
            "argv": [
                "cargo",
                "check",
                "-j",
                "1",
                "--manifest-path",
                "fuzz/zstd/Cargo.toml",
                "--bins",
                "--keep-going",
                "--message-format=short"
            ],
        }]),
        "{probed:#}"
    );
    assert_eq!(cases[1][0]["argv"][3], "2", "{probed:#}");
    assert_eq!(cases[2], json!([]), "{probed:#}");
}

/// A change to the zstd codec checks it for wasm32, which check-wasm32 never builds: the
/// browser crate does not depend on the codec (br-asupersync-t1fblr.36). A change to
/// the fuzz targets alone does not.
#[test]
fn a_zstd_codec_change_checks_it_for_wasm32() {
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"zstd_wasm_lanes": [
            {"paths": ["src/lib.rs", "asupersync-zstd/src/frame.rs"], "jobs": 1},
            {"paths": ["fuzz/zstd/fuzz_targets/zstd_roundtrip.rs", "src/lib.rs"], "jobs": 1},
        ]},
    }));
    let cases = probed["probe_results"]["zstd_wasm_lanes"]
        .as_array()
        .expect("zstd_wasm_lanes probe");
    assert_eq!(
        cases[0],
        json!([{
            "id": "check-wasm32-zstd",
            "kind": "build",
            "argv": [
                "cargo",
                "check",
                "-j",
                "1",
                "-p",
                "asupersync-zstd",
                "--target",
                "wasm32-unknown-unknown",
                "--keep-going",
                "--message-format=short"
            ],
        }]),
        "{probed:#}"
    );
    assert_eq!(cases[1], json!([]), "{probed:#}");
}

/// A run posts its receipt only on beads cited by commits no earlier run receipted. While
/// a batch stayed open each run posted again on every bead it cited: 77 beads per run,
/// 1395 receipt comments on 396 beads by 10-13.
#[test]
fn a_receipt_goes_only_on_beads_of_commits_no_earlier_run_receipted() {
    let mut commits: Vec<Value> = (1..=4).map(|n| commit(n, "dev@example.com", "x")).collect();
    commits[0]["beads"] = json!(["asupersync-a"]);
    commits[1]["beads"] = json!(["asupersync-b"]);
    commits[3]["beads"] = json!(["asupersync-b", "asupersync-c"]);
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"receipt_beads": [
            {"commits": commits, "posted_through": null},
            {"commits": commits, "posted_through": sha(2)},
            {"commits": commits, "posted_through": sha(4)},
            {"commits": commits, "posted_through": sha(9)},
        ]},
    }));
    assert_eq!(
        probed["probe_results"]["receipt_beads"],
        json!([
            ["asupersync-a", "asupersync-b", "asupersync-c"],
            ["asupersync-b", "asupersync-c"],
            [],
            ["asupersync-a", "asupersync-b", "asupersync-c"],
        ]),
        "{probed:#}"
    );
}

/// Touched feature-gated code gets an all-targets check, and a clippy lane that also
/// builds the required features of touched test targets: a lint in
/// tests/quic_h3_listener_streaming.rs (http3,tls) stayed red unseen for two days
/// because no lane ran clippy with those features (asupersync-bi2462.147).
#[test]
fn feature_gated_changes_are_linted_with_their_features_and_their_test_targets_features() {
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"feature_lanes": [
            {"src_features": ["http3"], "test_features": ["", "http3,tls"], "jobs": 1},
            {"src_features": [], "test_features": ["", "kafka"], "jobs": 2},
            {"src_features": [], "test_features": [""], "jobs": 1},
        ]},
    }));
    let cases = probed["probe_results"]["feature_lanes"]
        .as_array()
        .expect("feature_lanes probe");
    let ids = |case: &Value| -> Vec<String> {
        case.as_array()
            .expect("lanes")
            .iter()
            .map(|lane| lane["id"].as_str().expect("lane id").to_owned())
            .collect()
    };
    assert_eq!(
        ids(&cases[0]),
        ["check-features", "clippy-features"],
        "{probed:#}"
    );
    assert_eq!(
        cases[0][0]["argv"],
        json!([
            "cargo",
            "check",
            "-j",
            "1",
            "--all-targets",
            "--features",
            "http3",
            "--keep-going",
            "--message-format=short"
        ]),
        "{probed:#}"
    );
    assert_eq!(
        cases[0][1]["argv"],
        json!([
            "cargo",
            "clippy",
            "-j",
            "1",
            "--all-targets",
            "--features",
            "http3,tls",
            "--keep-going",
            "--message-format=short",
            "--",
            "-D",
            "warnings"
        ]),
        "{probed:#}"
    );
    assert_eq!(
        cases[0][1]["needs_clippy_component"],
        json!(true),
        "{probed:#}"
    );
    // A touched feature-gated test target alone is still linted with its features.
    assert_eq!(ids(&cases[1]), ["clippy-features"], "{probed:#}");
    assert_eq!(cases[1][0]["argv"][6], json!("kafka"), "{probed:#}");
    // Default-feature changes add neither lane.
    assert_eq!(ids(&cases[2]), Vec::<String>::new(), "{probed:#}");
}

/// Only this lane runs the rustdoc examples, the README's included (br-asupersync-69l7je).
/// It runs when a batch touches crate source or the README. One `Doc-tests` header owns
/// two libtest blocks (merged, then standalone doctests), so a failure is keyed by cargo's
/// `--doc` and names the doctest, spaces and all.
#[test]
fn doctests_run_for_source_or_readme_changes_and_a_failure_names_the_doctest() {
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"touches_rustdoc": [
            ["src/lib.rs"], ["README.md"], ["src/net/tcp/mod.rs", "docs/x.md"],
            ["tests/a.rs", "Cargo.toml"], ["docs/README.md", "scripts/x.py"],
        ]},
    }));
    assert_eq!(
        probed["probe_results"]["touches_rustdoc"],
        json!([true, true, true, false, false]),
        "{probed:#}"
    );

    let lane = json!({
        "id": "doctests", "kind": "test", "argv": ["cargo", "test", "--doc"],
        "expected_targets": ["doc"],
    });
    let green = "   Doc-tests asupersync\nrunning 3 tests\ntest src/a.rs - a (line 3) ... ok\ntest src/b.rs - b (line 9) - compile ... ok\ntest src/c.rs - c (line 1) ... ignored\ntest result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n\nrunning 1 test\ntest src/d.rs - d (line 5) ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n  Remote command finished: exit=0 in 1000ms\n";
    let red = "   Doc-tests asupersync\nrunning 2 tests\ntest src/a.rs - a (line 3) ... ok\ntest src/stream/mod.rs - stream::StreamExt::try_buffered (line 450) ... FAILED\n\nfailures:\n\nfailures:\n    src/stream/mod.rs - stream::StreamExt::try_buffered (line 450)\n\ntest result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n\nerror: doctest failed, to rerun pass `-p asupersync --doc`\n  Remote command finished: exit=101 in 1000ms\n";
    for (log, verdict, failing) in [
        (green, "green", json!([])),
        (
            red,
            "red",
            json!(["doc::src/stream/mod.rs - stream::StreamExt::try_buffered (line 450)"]),
        ),
    ] {
        let result = evaluate(&json!({
            "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": [lane.clone()]},
            "lane_logs": {"doctests": {sha(1): {"log": log, "client_exit": if verdict == "red" { 101 } else { 0 }}}},
        }));
        let doc = receipt(&result, "doctests");
        assert_eq!(doc["verdict"], verdict, "{doc:#}");
        assert_eq!(
            doc["failing_targets"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
            failing.as_array().cloned().unwrap_or_default(),
            "{doc:#}"
        );
    }
}

/// A commit that touches a guide runs the weekly row that compiles the guide's Rust samples
/// (asupersync-bi2462.256). Which guides those are is read from the `include_str!` lines.
#[test]
fn a_touched_guide_runs_the_row_that_compiles_its_samples() {
    const ROOT: &str = "src/lib.rs";
    const USERS: &str = "tests/fixtures/ucr01-host-worker-pump-consumer/src/lib.rs";
    const TLS: &str = "tests/fixtures/ucr01-host-worker-pump-consumer/src/tls.rs";
    const BRIDGE: &str = "asupersync-tokio-compat/src/lib.rs";
    let planted = json!({
        ROOT: "#[doc = include_str!(\"../README.md\")]\n#[doc = include_str!(\"../docs/a.md\")]",
        USERS: "#[doc = include_str!(\"../../../../README.md\")]\n#[doc = include_str!(\"../../../../docs/b.md\")]",
    });
    let read = |path: &str| {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
        std::fs::read_to_string(path).expect("a crate that compiles guides")
    };
    let real = json!({ROOT: read(ROOT), USERS: read(USERS), TLS: read(TLS), BRIDGE: read(BRIDGE)});
    let cases = [
        (&planted, json!(["docs/a.md"]), json!(["guide-doctests"])),
        // The lane `doctests` has the README of the package itself.
        (&planted, json!(["README.md"]), json!(["user-guides"])),
        (
            &planted,
            json!(["docs/b.md", "src/x.rs", "docs/a.md"]),
            json!(["guide-doctests", "user-guides"]),
        ),
        (&planted, json!(["docs/c.md", "a.md"]), json!([])),
        (
            &real,
            json!(["docs/atp_live_resume.md"]),
            json!(["guides[tls]"]),
        ),
        (&real, json!(["TESTING.md"]), json!(["guide-doctests"])),
        (&real, json!(["docs/onramp.md"]), json!(["user-guides"])),
        (
            &real,
            json!(["docs/integration.md"]),
            json!(["tokio-bridge"]),
        ),
        (&real, json!(["tests/a.rs", "docs/WASM.md"]), json!([])),
    ];
    let probes: Vec<Value> = cases
        .iter()
        .map(|(sources, paths, _)| json!({"paths": paths, "sources": sources}))
        .collect();
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"guide_lanes": probes},
    }));
    let expected: Vec<&Value> = cases.iter().map(|(_, _, rows)| rows).collect();
    assert_eq!(probed["probe_results"]["guide_lanes"], json!(expected));

    // Each of these rows is in the calendar and demands that samples passed. The guides that
    // need a feature have one row for each group in the manifest of their program.
    let probed = python(
        "rows = {row.id: row for row in w.PERIODIC_LANES}\n\
         weak = [name for name in w.GUIDE_LANES.values() \
         if 'doc' not in rows[name].expected_targets or not rows[name].min_passed]\n\
         print(json.dumps([len(w.GUIDE_LANES), weak, sorted(w.GUIDE_GROUPS)]))\n",
    );
    let manifest = read("tests/fixtures/ucr01-host-worker-pump-consumer/Cargo.toml");
    let features = manifest.split("[features]\n").nth(1).expect("its features");
    let mut groups: Vec<&str> = features
        .lines()
        .filter_map(|line| line.split_once(" = ["))
        .map(|(group, _)| group)
        .collect();
    groups.sort_unstable();
    assert_eq!(probed, json!([groups.len() + 3, [], groups]));
}

/// A batch that touches Cargo.toml or a top-level integration test runs the test
/// registration contract (bi2462.87): a commit that never ran `cargo test` can
/// still add a feature-gated test without its `[[test]]` required-features.
#[test]
fn manifest_or_top_level_test_changes_run_the_registration_contract() {
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"touches_test_registration": [
            ["Cargo.toml"],
            ["tests/new_native.rs"],
            ["src/lib.rs", "tests/atp/helper.rs"],
            ["src/lib.rs", "docs/x.md"],
            ["fuzz/Cargo.toml", "tests/fixtures/x.rs"],
        ]},
    }));
    assert_eq!(
        probed["probe_results"]["touches_test_registration"],
        json!([true, true, false, false, false]),
        "{probed:#}"
    );
}

/// The rotation (execution debt, br-asupersync-kh02d2) walks every default-feature
/// integration target in turn, gated and non-test entries aside. A decisive run
/// advances the cursor and an admission refusal does not. A new red is filed once,
/// a failed filing is retried by later runs, a red that persists gets no second
/// bead, and a later green run heals it.
#[test]
fn rotation_walks_default_targets_and_files_each_new_red_once() {
    let ok = |t: &str| {
        format!(
            "     Running tests/{t}.rs (x)\nrunning 1 test\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        )
    };
    let red = |t: &str| {
        format!(
            "     Running tests/{t}.rs (x)\nrunning 1 test\ntest pins ... FAILED\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        )
    };
    let fin = |code: u32| format!("  Remote command finished: exit={code} in 1ms\n");
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"rotation": [{
            "root_paths": [
                "tests/alpha.rs", "tests/beta.rs", "tests/gamma.rs", "tests/gated.rs",
                "tests/common", "tests/renamed_file.rs",
            ],
            "registry": {
                "tests/gated.rs": {"name": "gated", "features": ["cli"]},
                "tests/renamed_file.rs": {"name": "delta", "features": []},
            },
            "count": 2,
            "runs": [
                {"sha": "a1", "log": ok("alpha") + &red("beta") + &fin(101), "client_exit": 101, "file_as": null},
                {"sha": "a2", "log": "", "client_exit": 103},
                {"sha": "a3", "log": ok("delta") + &ok("gamma") + &fin(0), "file_as": "asupersync-rot1"},
                {"sha": "a4", "log": ok("alpha") + &red("beta") + &fin(101), "client_exit": 101, "file_as": "asupersync-dup"},
                {"sha": "a5", "log": ok("delta") + &ok("gamma") + &fin(0)},
                {"sha": "a6", "log": ok("alpha") + &ok("beta") + &fin(0)},
            ],
        }]},
    }));
    let rotation = &probed["probe_results"]["rotation"][0];
    assert_eq!(
        rotation["names"],
        json!(["alpha", "beta", "delta", "gamma"]),
        "{probed:#}"
    );
    let rounds = rotation["rounds"].as_array().expect("rounds");
    let summary: Vec<Value> = rounds
        .iter()
        .map(|r| {
            json!([
                r["picked"],
                r["verdict"],
                r["cursor"],
                r["new_red"],
                r["healed"],
                r["filed"],
                r["pending"]
            ])
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            json!([["alpha", "beta"], "red", 2, ["beta"], [], [], 1]),
            json!([["delta", "gamma"], "deferred", 2, [], [], [], 1]),
            json!([
                ["delta", "gamma"],
                "green",
                0,
                [],
                [],
                ["asupersync-rot1"],
                0
            ]),
            json!([["alpha", "beta"], "red", 2, [], [], [], 0]),
            json!([["delta", "gamma"], "green", 0, [], [], [], 0]),
            json!([["alpha", "beta"], "green", 2, [], ["beta"], [], 0]),
        ],
        "{probed:#}"
    );
    assert_eq!(
        rounds[3]["results"]["beta"],
        json!(["red", "asupersync-rot1"])
    );
    let filings = rotation["filings"].as_array().expect("filings");
    assert_eq!(
        filings.len(),
        3,
        "one payload, two failed attempts, then filed: {probed:#}"
    );
    for filing in filings {
        assert_eq!(filing["title"], "[main-watchdog] ROTATION RED at a1: beta");
        assert_eq!(filing["priority"], 1);
        assert_eq!(filing["new_targets"], json!(["beta::pins"]));
    }
}

/// RCH delivers cargo's stderr (the `Running` headers) apart from libtest's stdout
/// (the result blocks); the runner concatenates them. Reading "the last header
/// seen" filed rotation failures under the wrong target and recorded the failing
/// ones green (2026-09-29: api_surface_map_contract and
/// artifact_governance_scanner_contract). The k-th libtest block belongs to the
/// k-th header. A target at a nested path is named by its binary, not its file stem
/// (atp_per_module_logging_redaction_contract kept the rotation cursor stuck). When
/// blocks and headers do not pair up, only cargo's own list of failed binaries
/// names a target, and nothing is recorded green.
#[test]
fn rotation_attributes_each_failure_to_the_binary_that_printed_it() {
    let nested = "atp_per_module_logging_redaction_contract";
    let ok = |n: usize| {
        format!(
            "running {n} tests\ntest result: ok. {n} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        )
    };
    let headers = format!(
        "     Running tests/alpha.rs (target/debug/deps/alpha-0123abcd)\n     Running tests/atp/per_module/logging_redaction_contract.rs (target/debug/deps/{nested}-4567ef01)\n     Running tests/beta.rs (target/debug/deps/beta-89abcdef)\n"
    );
    // stdout first, then stderr: every header sits below every block.
    let paired = ok(3)
        + "running 1 test\ntest pins ... FAILED\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        + &ok(2)
        + &headers
        + &format!(
            "error: 1 target failed:\n    `-p asupersync --test {nested}`\n  Remote command finished: exit=101 in 1ms\n"
        );
    // A failing test's captured output echoes a libtest header: four blocks, three
    // headers. cargo names two failed binaries, so neither test can be placed.
    let unpaired = String::from(
        "running 1 test\ntest one ... FAILED\n\nfailures:\n\n---- one stdout ----\nrunning 1 test\n\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n",
    ) + &ok(3)
        + "running 2 tests\ntest two ... FAILED\ntest result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        + &headers
        + "error: 2 targets failed:\n    `-p asupersync --test alpha`\n    `-p asupersync --test beta`\n  Remote command finished: exit=101 in 1ms\n";
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"rotation": [{
            "root_paths": ["tests/alpha.rs", "tests/beta.rs", "tests/atp"],
            "registry": {
                "tests/atp/per_module/logging_redaction_contract.rs": {"name": nested, "features": []},
            },
            "count": 3,
            "runs": [
                {"sha": "b1", "log": paired, "client_exit": 101, "file_as": "asupersync-rota"},
                {"sha": "b2", "log": unpaired, "client_exit": 101, "file_as": "asupersync-rotb"},
            ],
        }]},
    }));
    let rotation = &probed["probe_results"]["rotation"][0];
    let rounds = rotation["rounds"].as_array().expect("rounds");
    assert_eq!(rounds[0]["verdict"], "red", "{probed:#}");
    assert_eq!(rounds[0]["new_red"], json!([nested]), "{probed:#}");
    assert_eq!(
        rounds[0]["results"],
        json!({"alpha": ["green", null], nested: ["red", "asupersync-rota"], "beta": ["green", null]}),
        "{probed:#}"
    );
    assert_eq!(
        rotation["filings"][0]["new_targets"],
        json!([format!("{nested}::pins")]),
        "{probed:#}"
    );
    // Unpaired: cargo's list still marks alpha and beta red; the nested target, which
    // may well have passed, is not healed on this evidence.
    assert_eq!(rounds[1]["new_red"], json!(["alpha", "beta"]), "{probed:#}");
    assert_eq!(rounds[1]["healed"], json!([]), "{probed:#}");
    assert_eq!(
        rounds[1]["results"][nested],
        json!(["red", "asupersync-rota"]),
        "{probed:#}"
    );
}

/// The browser SDK's Node suites run on the watchdog host (Node, not Cargo), one
/// `=== node-suite <path> exit=<code>` marker after each suite's output (bi2462.135).
/// A failing test is keyed by suite and test name. The file-level entry, which names
/// the suite by its path in a per-run temporary snapshot, never becomes a key, so a
/// persisting red is not refiled every run. A missing fake-indexeddb reference is the
/// host's gap: undecided, never green and never red.
#[test]
fn node_suites_are_keyed_by_suite_and_test_and_a_missing_reference_proves_nothing() {
    let head = sha(9);
    let node = |id: &str| json!({"id": id, "kind": "node", "argv": ["node"], "suites": ["scripts/test_browser_a.mjs", "scripts/test_browser_b.mjs"]});
    let stats =
        |pass: u32, fail: u32| format!("ℹ tests {}\nℹ pass {pass}\nℹ fail {fail}\n", pass + fail);
    let green = format!(
        "✔ one (1.0ms)\n{}=== node-suite scripts/test_browser_a.mjs exit=0\n{}=== node-suite scripts/test_browser_b.mjs exit=0\n",
        stats(3, 0),
        stats(2, 0)
    );
    let red = format!(
        "{}=== node-suite scripts/test_browser_a.mjs exit=0\n✖ fails on purpose (1.04ms)\n{}✖ failing tests:\n✖ fails on purpose (1.04ms)\n✖ /tmp/asupersync_watchdog_node_x1/scripts/test_browser_b.mjs (5.1ms)\n=== node-suite scripts/test_browser_b.mjs exit=1\n",
        stats(3, 0),
        stats(1, 1)
    );
    let timed_out = format!(
        "{}=== node-suite scripts/test_browser_a.mjs exit=0\n=== node-suite scripts/test_browser_b.mjs exit=timeout\n",
        stats(3, 0)
    );
    let no_reference = format!(
        "{}=== node-suite scripts/test_browser_a.mjs exit=0\nError: Artifact transaction tests require fake-indexeddb 6.2.5.\n{}=== node-suite scripts/test_browser_b.mjs exit=1\n",
        stats(3, 0),
        stats(0, 1)
    );
    let absent = "=== node-suite scripts/test_browser_a.mjs exit=absent\n=== node-suite scripts/test_browser_b.mjs exit=absent\n";
    let no_node = "=== node-suite scripts/test_browser_a.mjs exit=no-node\n=== node-suite scripts/test_browser_b.mjs exit=no-node\n";
    let scenario = json!({
        "plan": {
            "commits": [commit(9, "dev@example.com", "nine")],
            "lanes": [node("green"), node("red"), node("timed-out"), node("no-reference"), node("absent"), node("no-node")],
        },
        "lane_logs": {
            "green": {head.clone(): {"log": green}},
            "red": {head.clone(): {"log": red}},
            "timed-out": {head.clone(): {"log": timed_out}},
            "no-reference": {head.clone(): {"log": no_reference}},
            "absent": {head.clone(): {"log": absent}},
            "no-node": {head.clone(): {"log": no_node}},
        },
    });
    let result = evaluate(&scenario);
    let green = receipt(&result, "green");
    assert_eq!(green["verdict"], "green", "{result:#}");
    assert_eq!(green["counts"]["passed"], 5);
    let red = receipt(&result, "red");
    assert_eq!(red["verdict"], "red", "{result:#}");
    assert_eq!(
        red["failing_targets"],
        json!(["scripts/test_browser_b.mjs::fails on purpose"]),
        "{result:#}"
    );
    assert_eq!(
        receipt(&result, "timed-out")["failing_targets"],
        json!(["scripts/test_browser_b.mjs::(suite failed, exit timeout)"]),
        "{result:#}"
    );
    for lane in ["no-reference", "absent", "no-node"] {
        assert_eq!(
            receipt(&result, lane)["verdict"],
            "no-evidence",
            "{lane}: {result:#}"
        );
    }
    assert!(
        receipt(&result, "no-reference")["reason"]
            .as_str()
            .expect("reason")
            .contains("WATCHDOG_FAKE_INDEXEDDB_SOURCE"),
        "{result:#}"
    );
}

/// The feature-gated rotation (br-asupersync-kh02d2.1) runs what the test build compiles
/// out. The test build has the defaults plus what a path dev-dependency unifies in (here
/// `extra`, which turns on `implied`), so a target that needs only those belongs to the
/// default rotation. Any other target is a row keyed by the features its code needs:
/// its required-features plus every manifest feature a cfg names (not a comment or a
/// string; an undefined name would make `--features` fail the run), in its own file or in
/// one below it: five journeys through `atp local-*` stood in files that only a `mod`
/// named, and no run ever had their feature. An exempt feature drops the target, and one
/// pick never spans two feature sets.
#[test]
fn feature_rotation_runs_what_the_test_build_compiles_out_one_feature_set_at_a_time() {
    let probed = evaluate(&json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"feature_rotation": [{
            "manifest": {
                "package": {"name": "asupersync"},
                "features": {
                    "default": ["core"], "core": [], "extra": ["implied", "dep:serde"],
                    "implied": [], "tls": ["dep:rustls"], "cli": ["tls"], "tower": [],
                    "loom-tests": [],
                },
                "dev-dependencies": {
                    "conformance": {"package": "asupersync-conformance", "path": "conformance"},
                    "serde_json": "1",
                },
            },
            "members": {"conformance": {"dependencies": {
                "asupersync": {"path": "..", "default-features": false, "features": ["extra"]},
            }}},
            "registry": {
                "tests/cli_a.rs": {"name": "cli_a", "features": ["cli"]},
                "tests/nested/tls_b.rs": {"name": "tls_b", "features": ["tls"]},
                "tests/tls_d.rs": {"name": "tls_d", "features": ["implied", "tls"]},
                "tests/implied_only.rs": {"name": "implied_only", "features": ["implied"]},
                "tests/loom.rs": {"name": "loom", "features": ["loom-tests"]},
            },
            "sources": {
                "tests/cli_a.rs": "",
                "tests/nested/tls_b.rs": "",
                "tests/tls_d.rs": "",
                "tests/implied_only.rs": "",
                "tests/loom.rs": "",
                "tests/plain.rs": "#[test]\nfn t() {}\n",
                "tests/inner.rs": "#[cfg(feature = \"tower\")]\nmod tower_tests {}\n#[cfg(all(feature = \"extra\", not(feature = \"tls\")))]\nmod x {}\n#[cfg(feature = \"no-such-feature\")]\nmod y {}\n",
                "tests/mentions.rs": "// cfg(feature = \"tls\") in a comment\nconst S: &str = \"#[cfg(feature = \\\"cli\\\")]\";\nconst Q: char = '\"';\n",
                "tests/tls_c.rs": "#[cfg_attr(feature = \"tls\", ignore)]\n#[test]\nfn t() {}\n",
                "tests/common/mod.rs": "#[cfg(feature = \"tls\")]\npub fn helper() {}\n",
                "tests/journey.rs": "#[cfg(unix)]\n#[path = \"steps/first.rs\"]\nmod first;\n",
                "tests/steps/first.rs": "mod second;\n",
                "tests/steps/second.rs": "#[cfg(feature = \"tower\")]\n#[test]\nfn t() {}\n",
            },
            "count": 2,
            "picks": 5,
        }]},
    }));
    let result = &probed["probe_results"]["feature_rotation"][0];
    assert_eq!(
        result["test_build"],
        json!(["core", "extra", "implied"]),
        "{probed:#}"
    );
    assert_eq!(
        result["rows"],
        json!([
            ["cli", "cli_a"],
            ["tls", "tls_b"],
            ["tls", "tls_c"],
            ["tls", "tls_d"],
            ["tls,tower", "inner"],
            ["tower", "journey"]
        ]),
        "{probed:#}"
    );
    // `tls_d` shares the `tls` build (it needs `implied` too, which the test build has),
    // and its pick still names `implied`: cargo checks required-features as written.
    assert_eq!(
        result["picks"],
        json!([
            {"features": "cli", "picked": ["cli_a"], "cursor": 1},
            {"features": "tls", "picked": ["tls_b", "tls_c"], "cursor": 3},
            {"features": "implied,tls", "picked": ["tls_d"], "cursor": 4},
            {"features": "tls,tower", "picked": ["inner"], "cursor": 5},
            {"features": "tower", "picked": ["journey"], "cursor": 0},
        ]),
        "{probed:#}"
    );
}

fn hedge_log(with_newer: bool) -> String {
    let mut log = String::from(
        "     Running tests/hedge_native.rs (x)\nrunning 2 tests\ntest cancel_test ... FAILED\ntest result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.00s\n",
    );
    if with_newer {
        log.push_str("     Running tests/newer_contract.rs (x)\nrunning 1 test\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n");
    }
    log.push_str("  Remote command finished: exit=101 in 1000ms\n");
    log
}

/// The first real run's failure shape (bi2462.147.2): a targeted lane at the batch
/// head names a target (`newer_contract`) that only the head commit added, and the
/// red target (`hedge_native`) appeared at commit 3.
fn new_target_mid_batch_scenario(disable_filter: bool) -> Value {
    let lane = json!({
        "id": "targeted-tests[default]", "kind": "test",
        "argv": ["cargo", "test", "--test", "hedge_native", "--test", "newer_contract"],
        "expected_targets": ["hedge_native", "newer_contract"],
    });
    json!({
        "plan": {
            "commits": (1..=5u8).map(|n| commit(n, "dev@example.com", "c")).collect::<Vec<_>>(),
            "lanes": [lane],
        },
        "state": {"known_reds": {}},
        "disable_target_filter": disable_filter,
        "absent_targets": {
            sha(1): ["hedge_native", "newer_contract"],
            sha(2): ["hedge_native", "newer_contract"],
            sha(3): ["newer_contract"],
            sha(4): ["newer_contract"],
        },
        "lane_logs": {"targeted-tests[default]": {
            sha(3): {"log": hedge_log(false)},
            sha(4): {"log": hedge_log(false)},
            sha(5): {"log": hedge_log(true)},
        }},
    })
}

#[test]
fn bisect_probes_only_request_targets_that_exist_at_the_probed_commit() {
    let result = evaluate(&new_target_mid_batch_scenario(false));
    let lane = receipt(&result, "targeted-tests[default]");
    assert_eq!(lane["verdict"], "red");
    assert_eq!(lane["new_red"], json!(["hedge_native::cancel_test"]));
    assert_eq!(lane["culprit"], sha(3), "{result:#}");
    assert_eq!(lane["culprit_exact"], true);
    let probes = lane["bisect_probes"].as_array().expect("probes");
    assert_eq!(probes[0]["sha"], sha(3));
    assert_eq!(probes[0]["verdict"], "red");
    assert_eq!(probes[1]["sha"], sha(2));
    assert_eq!(
        probes[1]["verdict"], "target-absent",
        "a commit without the failing target cannot hold its red and is not run"
    );

    // Without the filter, cargo refuses a probe that asks for the red target before the
    // commit that added it. That must read as undecided (a range), never as a confident
    // culprit. (Probes ask only for the red target, so `newer_contract` is never asked.)
    let unfiltered = evaluate(&new_target_mid_batch_scenario(true));
    let lane = receipt(&unfiltered, "targeted-tests[default]");
    assert_eq!(lane["culprit_exact"], false, "{unfiltered:#}");
    assert_eq!(lane["bisect_probes"][0]["verdict"], "red", "{unfiltered:#}");
    assert_eq!(lane["bisect_probes"][1]["sha"], sha(2));
    assert_eq!(lane["bisect_probes"][1]["verdict"], "no-evidence");
}

fn beta_log(red: bool, with_others: bool) -> String {
    let mut log = String::new();
    if with_others {
        log.push_str("     Running tests/alpha_native.rs (x)\nrunning 1 test\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n");
    }
    log.push_str("     Running tests/beta_native.rs (x)\nrunning 2 tests\n");
    if red {
        log.push_str("test beta_case ... FAILED\ntest result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.00s\n");
    } else {
        log.push_str("test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.00s\n");
    }
    if with_others {
        log.push_str("     Running tests/gamma_native.rs (x)\nrunning 1 test\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n");
    }
    log.push_str(if red {
        "  Remote command finished: exit=101 in 1000ms\n"
    } else {
        "  Remote command finished: exit=0 in 1000ms\n"
    });
    log
}

/// A bisect probe builds only the binaries that own the new red, not every target the
/// batch touched: each `--test X` is its own binary, so the red tests run as in the full
/// lane. On 10-11 each full-lane probe of a ~30-target lane took about 45 min.
#[test]
fn a_bisect_probe_builds_only_the_targets_that_own_the_red() {
    let lane = json!({
        "id": "targeted-tests[tls]", "kind": "test",
        "argv": ["cargo", "test", "--features", "tls", "--test", "alpha_native", "--test", "beta_native", "--test", "gamma_native"],
        "expected_targets": ["alpha_native", "beta_native", "gamma_native"],
    });
    let result = evaluate(&json!({
        "plan": {
            "commits": (1..=5u8).map(|n| commit(n, "dev@example.com", "c")).collect::<Vec<_>>(),
            "lanes": [lane],
        },
        "state": {"known_reds": {}},
        "lane_logs": {"targeted-tests[tls]": {
            sha(2): {"log": beta_log(false, false)},
            sha(3): {"log": beta_log(true, false)},
            sha(5): {"log": beta_log(true, true)},
        }},
    }));
    let lane = receipt(&result, "targeted-tests[tls]");
    assert_eq!(
        lane["new_red"],
        json!(["beta_native::beta_case"]),
        "{result:#}"
    );
    assert_eq!(lane["culprit"], sha(3), "{result:#}");
    assert_eq!(lane["culprit_exact"], true, "{result:#}");
    let probes = lane["bisect_probes"].as_array().expect("probes");
    assert_eq!(probes.len(), 2, "{result:#}");
    for probe in probes {
        assert_eq!(
            probe["command"], "cargo test --features tls --test beta_native",
            "a probe keeps the lane's flags and builds only the red target: {result:#}"
        );
    }
    assert_eq!(
        lane["command"],
        "cargo test --features tls --test alpha_native --test beta_native --test gamma_native",
        "the head run still covers every target"
    );
}

fn lib_log(results: &[(&str, bool)], filtered: usize) -> String {
    let failed = results.iter().filter(|(_, ok)| !ok).count();
    let mut log = format!(
        "     Running unittests src/lib.rs (target/debug/deps/asupersync-abc)\nrunning {} tests\n",
        results.len()
    );
    for (name, ok) in results {
        log.push_str(&format!(
            "test {name} ... {}\n",
            if *ok { "ok" } else { "FAILED" }
        ));
    }
    let exit = if failed == 0 { 0 } else { 101 };
    log.push_str(&format!(
        "test result: {}. {} passed; {failed} failed; 0 ignored; 0 measured; {filtered} filtered out; finished in 0.01s\n  Remote command finished: exit={exit} in 1000ms\n",
        if failed == 0 { "ok" } else { "FAILED" },
        results.len() - failed
    ));
    log
}

/// A lib red is bisected with only its own unit tests, by exact name: each probe of the
/// whole targeted-lib lane ran every touched unit test, and on 10-12 one probe took 8 h.
/// A probe where the red test does not exist yet (zero tests matched, the binary ran) is
/// clear, not undecided.
#[test]
fn a_lib_red_is_bisected_with_only_its_own_unit_tests() {
    let lane = json!({
        "id": "targeted-lib", "kind": "test",
        "argv": ["cargo", "test", "--features", "tls", "--lib", "--", "net", "runtime"],
        "expected_targets": [], "lib_filters": ["net", "runtime"],
    });
    let result = evaluate(&json!({
        "plan": {
            "commits": (1..=5u8).map(|n| commit(n, "dev@example.com", "c")).collect::<Vec<_>>(),
            "lanes": [lane],
        },
        "state": {"known_reds": {}},
        "lane_logs": {"targeted-lib": {
            sha(2): {"log": lib_log(&[], 900)},
            sha(3): {"log": lib_log(&[("net::x::tests::new_red", false)], 900)},
            sha(5): {"log": lib_log(&[("net::x::tests::old", true), ("net::x::tests::new_red", false)], 900)},
        }},
    }));
    let lib = receipt(&result, "targeted-lib");
    assert_eq!(
        lib["new_red"],
        json!(["lib::net::x::tests::new_red"]),
        "{result:#}"
    );
    assert_eq!(lib["culprit"], sha(3), "{result:#}");
    assert_eq!(lib["culprit_exact"], true, "{result:#}");
    let probes = lib["bisect_probes"].as_array().expect("probes");
    assert_eq!(probes.len(), 2, "{result:#}");
    for probe in probes {
        assert_eq!(
            probe["command"], "cargo test --features tls --lib -- net::x::tests::new_red --exact",
            "a lib probe keeps the lane's flags and runs only the red unit test: {result:#}"
        );
    }
    assert_eq!(
        lib["command"], "cargo test --features tls --lib -- net runtime",
        "the head run still covers every touched module"
    );
}

/// A red only the head run saw is probed once more at the head before a commit is
/// named. A test that fails once on a loaded worker lands on the head with every probe
/// clear (147.139 blamed a beads-only commit); it is filed as flaky, P1, with no culprit.
#[test]
fn a_head_only_red_is_confirmed_before_the_head_commit_is_blamed() {
    let scenario = |head_runs: Value| {
        json!({
            "plan": {
                "commits": (1..=5u8).map(|n| commit(n, "dev@example.com", "c")).collect::<Vec<_>>(),
                "lanes": [{
                    "id": "targeted-tests[default]", "kind": "test",
                    "argv": ["cargo", "test", "--test", "alpha_native", "--test", "beta_native", "--test", "gamma_native"],
                    "expected_targets": ["alpha_native", "beta_native", "gamma_native"],
                }],
            },
            "state": {"known_reds": {}},
            "lane_logs": {"targeted-tests[default]": {
                sha(3): {"log": beta_log(false, false)},
                sha(4): {"log": beta_log(false, false)},
                sha(5): head_runs,
            }},
        })
    };

    let flaky = evaluate(&scenario(json!([
        {"log": beta_log(true, true)},
        {"log": beta_log(false, false)},
    ])));
    let lane = receipt(&flaky, "targeted-tests[default]");
    assert_eq!(lane["not_reproduced"], true, "{flaky:#}");
    assert!(lane["culprit"].is_null(), "{flaky:#}");
    assert_eq!(lane["culprit_exact"], false);
    let probes = lane["bisect_probes"].as_array().expect("probes");
    let confirm = probes.last().expect("confirm probe");
    assert_eq!(confirm["sha"], sha(5));
    assert_eq!(confirm["confirm"], true);
    assert_eq!(confirm["verdict"], "green");
    assert_eq!(confirm["command"], "cargo test --test beta_native");
    let payload = &flaky["bead_payloads"][0];
    assert!(
        payload["title"]
            .as_str()
            .expect("title")
            .starts_with("[main-watchdog] FLAKY targeted-tests[default] at "),
        "{payload:#}"
    );
    assert_eq!(payload["priority"], 1);
    assert!(payload["culprit"].is_null());
    assert!(
        payload["labels"]
            .as_array()
            .expect("labels")
            .contains(&json!("flaky"))
    );

    // A red the head commit caused fails again and is blamed on it.
    let real = evaluate(&scenario(json!({"log": beta_log(true, true)})));
    let lane = receipt(&real, "targeted-tests[default]");
    assert_eq!(lane["not_reproduced"], false, "{real:#}");
    assert_eq!(lane["culprit"], sha(5));
    assert_eq!(lane["culprit_exact"], true);
    assert_eq!(real["bead_payloads"][0]["priority"], 0);
    assert_eq!(real["bead_payloads"][0]["culprit"], sha(5));
}

fn alpha_gamma_log(alpha_red: bool, gamma_red: bool) -> String {
    let mut log = String::new();
    for (target, test, red) in [
        ("alpha_native", "alpha_case", alpha_red),
        ("gamma_native", "gamma_case", gamma_red),
    ] {
        log.push_str(&format!(
            "     Running tests/{target}.rs (x)\nrunning 2 tests\n"
        ));
        log.push_str(&if red {
            format!("test {test} ... FAILED\ntest result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.00s\n")
        } else {
            "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.00s\n".to_owned()
        });
    }
    log.push_str(if alpha_red || gamma_red {
        "  Remote command finished: exit=101 in 1000ms\n"
    } else {
        "  Remote command finished: exit=0 in 1000ms\n"
    });
    log
}

/// Two reds in one lane that different commits caused get one bead each, blaming each
/// one's own first red commit. On 10-12 an allocation red (d7ba86cfe) and an fs red
/// (f9a806fa2) shared targeted-tests[default], and the single bisect of the pair
/// would have blamed both on d7ba86cfe.
#[test]
fn reds_in_one_lane_from_different_commits_are_each_blamed_on_their_own_commit() {
    let lane = json!({
        "id": "targeted-tests[default]", "kind": "test",
        "argv": ["cargo", "test", "--test", "alpha_native", "--test", "gamma_native"],
        "expected_targets": ["alpha_native", "gamma_native"],
    });
    // alpha_case is red from commit 3, gamma_case from commit 6.
    let mut logs = serde_json::Map::new();
    for n in 1..=8u8 {
        logs.insert(sha(n), json!({"log": alpha_gamma_log(n >= 3, n >= 6)}));
    }
    let result = evaluate(&json!({
        "plan": {
            "commits": (1..=8u8).map(|n| commit(n, "dev@example.com", "c")).collect::<Vec<_>>(),
            "lanes": [lane],
        },
        "state": {"known_reds": {}},
        "lane_logs": {"targeted-tests[default]": logs},
    }));

    let payloads = result["bead_payloads"].as_array().expect("payloads");
    assert_eq!(payloads.len(), 2, "{result:#}");
    let blamed: Vec<(Value, Value)> = payloads
        .iter()
        .map(|p| (p["new_targets"].clone(), p["culprit"].clone()))
        .collect();
    assert_eq!(
        blamed,
        vec![
            (json!(["alpha_native::alpha_case"]), json!(sha(3))),
            (json!(["gamma_native::gamma_case"]), json!(sha(6))),
        ],
        "{result:#}"
    );
    let known = &result["state"]["known_reds"]["targeted-tests[default]"];
    assert_eq!(known["alpha_native::alpha_case"]["culprit"], sha(3));
    assert_eq!(known["gamma_native::gamma_case"]["culprit"], sha(6));
    let lane = receipt(&result, "targeted-tests[default]");
    assert_eq!(lane["culprit"], sha(3));
    assert_eq!(
        lane["red_groups"],
        json!([
            {"targets": ["alpha_native::alpha_case"], "culprit": sha(3), "culprit_exact": true,
             "pre_existing": false, "not_reproduced": false},
            {"targets": ["gamma_native::gamma_case"], "culprit": sha(6), "culprit_exact": true,
             "pre_existing": false, "not_reproduced": false},
        ])
    );
    // The second bisect builds only the binary that owns the later red.
    let probes = lane["bisect_probes"].as_array().expect("probes");
    assert!(
        probes
            .iter()
            .any(|p| p["command"] == "cargo test --test gamma_native"),
        "{probes:#?}"
    );
}

/// A new red that an open bead already names is attached to that bead without a
/// bisect; only the untracked red is bisected. On 10-12 a run's serial bisects would
/// have spent about 30 h re-deriving culprits that open beads already recorded.
#[test]
fn a_new_red_an_open_bead_already_names_is_attached_to_it_without_a_bisect() {
    let lane = json!({
        "id": "targeted-tests[default]", "kind": "test",
        "argv": ["cargo", "test", "--test", "alpha_native", "--test", "gamma_native"],
        "expected_targets": ["alpha_native", "gamma_native"],
    });
    let mut logs = serde_json::Map::new();
    for n in 1..=8u8 {
        logs.insert(sha(n), json!({"log": alpha_gamma_log(n >= 3, n >= 6)}));
    }
    let result = evaluate(&json!({
        "plan": {
            "commits": (1..=8u8).map(|n| commit(n, "dev@example.com", "c")).collect::<Vec<_>>(),
            "lanes": [lane],
        },
        "state": {"known_reds": {}},
        "lane_logs": {"targeted-tests[default]": logs},
        "open_issues": [{
            "id": "asupersync-tracked", "status": "open",
            "title": "alpha_native flake", "description": "alpha_case fails under load",
        }],
    }));

    let lane = receipt(&result, "targeted-tests[default]");
    assert_eq!(
        lane["tracked_red"],
        json!({"alpha_native::alpha_case": "asupersync-tracked"}),
        "{result:#}"
    );
    let known = &result["state"]["known_reds"]["targeted-tests[default]"];
    assert_eq!(
        known["alpha_native::alpha_case"]["bead"],
        "asupersync-tracked"
    );
    assert!(known["alpha_native::alpha_case"]["culprit"].is_null());
    assert_eq!(known["gamma_native::gamma_case"]["culprit"], sha(6));
    let payloads = result["bead_payloads"].as_array().expect("payloads");
    assert_eq!(payloads.len(), 1, "{result:#}");
    assert_eq!(
        payloads[0]["new_targets"],
        json!(["gamma_native::gamma_case"])
    );
    let probes = lane["bisect_probes"].as_array().expect("probes");
    assert!(
        probes
            .iter()
            .all(|p| p["command"] == "cargo test --test gamma_native"),
        "only the untracked red is bisected: {probes:#?}"
    );
}

#[test]
fn a_targeted_green_heals_only_the_targets_it_ran() {
    let lane = json!({
        "id": "targeted-tests[default]", "kind": "test",
        "argv": ["cargo", "test", "--test", "alpha_native"],
        "expected_targets": ["alpha_native"],
    });
    let known = json!({"known_reds": {"targeted-tests[default]": {
        "hedge_native::cancel_test": {"bead": "asupersync-bi2462.165"},
        "alpha_native::old_red": {"bead": "asupersync-known2"},
    }}});
    let scenario = json!({
        "plan": {"commits": [commit(1, "dev@example.com", "c")], "lanes": [lane]},
        "state": known,
        "lane_logs": {"targeted-tests[default]": {sha(1): {"log": test_green("alpha_native", 4)}}},
    });
    let result = evaluate(&scenario);
    assert_eq!(
        receipt(&result, "targeted-tests[default]")["healed"],
        json!(["alpha_native::old_red"])
    );
    assert_eq!(
        result["state"]["known_reds"]["targeted-tests[default]"],
        json!({"hedge_native::cancel_test": {"bead": "asupersync-bi2462.165"}}),
        "a run that never executed hedge_native cannot heal it"
    );
}

#[test]
fn a_healed_red_is_reported_on_its_bead_and_closes_it_only_when_nothing_it_tracks_is_red() {
    let lane = |id: &str, target: &str| json!({"id": id, "kind": "test", "argv": ["cargo", "test", "--test", target], "expected_targets": [target]});
    let scenario = json!({
        "plan": {"commits": [commit(1, "dev@example.com", "c")],
                 "lanes": [lane("a", "alpha_native"), lane("b", "beta_native")]},
        "state": {
            "known_reds": {
                "a": {
                    "alpha_native::shared": {"bead": "asupersync-shared"},
                    "alpha_native::solo": {"bead": "asupersync-solo"},
                    "alpha_native::owned": {"bead": "asupersync-owned"},
                    "alpha_native::queued": {"bead": null},
                },
                // Lane b never runs gamma_native, so this red cannot heal here.
                "b": {"gamma_native::other": {"bead": "asupersync-shared"}},
            },
            "pending_beads": [
                {"lane": "a", "new_targets": ["alpha_native::queued"], "title": "healed before filing"},
                {"lane": "b", "new_targets": ["gamma_native::x"], "title": "still red"},
            ],
        },
        "lane_logs": {
            "a": {sha(1): {"log": test_green("alpha_native", 4)}},
            "b": {sha(1): {"log": test_green("beta_native", 2)}},
        },
        "open_issues": [
            {"id": "asupersync-shared", "status": "open"},
            {"id": "asupersync-solo", "status": "open"},
            {"id": "asupersync-owned", "status": "in_progress", "assignee": "SomeAgent"},
        ],
    });
    let result = evaluate(&scenario);
    let argv: Vec<Vec<String>> =
        serde_json::from_value(result["heal_calls"].clone()).expect("recorded br calls");
    let calls: Vec<&[String]> = argv.iter().map(|call| br_args(call)).collect();
    let commented: Vec<&str> = calls
        .iter()
        .filter(|call| call[0] == "comments")
        .map(|call| call[2].as_str())
        .collect();
    let closed: Vec<&str> = calls
        .iter()
        .filter(|call| call[0] == "close")
        .map(|call| call[1].as_str())
        .collect();
    assert_eq!(
        commented,
        ["asupersync-owned", "asupersync-shared", "asupersync-solo"],
        "every filed bead with a heal gets the receipt: {calls:?}"
    );
    assert_eq!(
        closed,
        ["asupersync-solo"],
        "closed only when open, unassigned and nothing it tracks is red: {calls:?}"
    );
    let shared_note = calls
        .iter()
        .find(|call| call[0] == "comments" && call[2] == "asupersync-shared")
        .expect("shared comment");
    assert!(shared_note[4].contains("stays open"), "{shared_note:?}");
    let pending: Vec<&str> = result["state"]["pending_beads"]
        .as_array()
        .expect("pending")
        .iter()
        .map(|payload| payload["title"].as_str().expect("title"))
        .collect();
    assert_eq!(
        pending,
        ["still red"],
        "a queued filing for a healed red is dropped"
    );
}

#[test]
fn an_already_tracked_red_is_not_filed_again() {
    let hedge = "hedge_factory_native::cancellation_during_backup_delay_stops_primary_and_never_launches_backup";
    let tracked = json!({
        "id": "asupersync-bi2462.165",
        "title": "Owner cancellation never reaches parked branches",
        "description": "tests/hedge_factory_native.rs::cancellation_during_backup_delay_stops_primary_and_never_launches_backup",
    });
    let unrelated =
        json!({"id": "asupersync-x1", "title": "cancellation_during_backup", "description": ""});
    let scenario = json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"existing_bead_for": [
            {"new_targets": [hedge], "open_issues": [unrelated.clone(), tracked.clone()]},
            {"new_targets": [hedge, "hedge_factory_native::other_test"], "open_issues": [tracked.clone()]},
            {"new_targets": ["remote exit 101"], "open_issues": [tracked]},
            {"new_targets": [hedge], "open_issues": [unrelated]},
        ]},
    });
    assert_eq!(
        evaluate(&scenario)["probe_results"]["existing_bead_for"],
        json!(["asupersync-bi2462.165", null, null, null]),
        "whole-word match on every new test; a partial name or an error-keyed red never matches"
    );
}

#[test]
fn a_failed_bead_filing_is_queued_and_retried_not_lost() {
    // A red enters known_reds on first sight, so its payload is never produced
    // again. On 2026-09-25 the tracker refused every write for hours; a filing
    // that failed then must survive until a later run can file it.
    let lane = "targeted-tests[default]";
    let payload =
        |title: &str, target: &str| json!({"title": title, "lane": lane, "new_targets": [target]});
    let tracked = json!({"id": "asupersync-x9", "title": "t2 is broken",
                         "description": "beta_native::t2 fails"});
    let scenario = json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"file_or_queue": [{
            "state": {"known_reds": {lane: {
                "alpha_native::t1": {"bead": null}, "beta_native::t2": {"bead": null}}}},
            "rounds": [
                {"payloads": [payload("RED t1", "alpha_native::t1")], "fail_titles": ["RED t1"]},
                {"payloads": [payload("RED t2", "beta_native::t2")],
                 "fail_titles": ["RED t1", "RED t2"]},
                {"payloads": [], "open_issues": [tracked]},
                {"payloads": []},
            ],
        }]},
    });
    let rounds = &evaluate(&scenario)["probe_results"]["file_or_queue"][0];
    let pending = |i: usize| rounds[i]["pending"].clone();
    assert_eq!(pending(0), json!(["RED t1"]), "a failed filing is queued");
    assert_eq!(
        pending(1),
        json!(["RED t1", "RED t2"]),
        "retried, still failing"
    );
    assert_eq!(
        pending(2),
        json!([]),
        "the recovered tracker drains the queue"
    );
    assert_eq!(
        rounds[2]["beads"][lane],
        json!({"alpha_native::t1": "filed:RED t1", "beta_native::t2": "asupersync-x9"}),
        "the queued red is filed; one that gained an open bead meanwhile is recorded, not refiled"
    );
    assert_eq!(pending(3), json!([]));
}

/// A commit for the rule-3 ledger (bi2462.147.1): `hh:mm` on 2026-09-24 UTC.
fn ledger_commit(n: u8, email: &str, at: &str, message: &str, path: &str) -> Value {
    let mut c = commit(n, email, message);
    c["committed_at"] = json!(format!("2026-09-24T{at}:00+00:00"));
    c["paths"] = json!([path]);
    c["is_merge"] = json!(false);
    // A module without a unit test: the default check answers it.
    c["owed"] = json!({"lib_filters": ["a"], "lib_untested": ["a"]});
    c
}

fn run_receipt(head: u8, at: &str, verdict: &str, culprit: Option<u8>) -> Value {
    json!({
        "sha": sha(head),
        "recorded_at": format!("2026-09-24T{at}:00+00:00"),
        "lane": "check-default",
        "verdict": verdict,
        "culprit": culprit.map(sha),
    })
}

fn ledger_probe(receipts: Vec<Value>) -> Value {
    ledger_probe_with(receipts, json!({}), json!([]))
}

/// `filed` maps escalated commits to their beads; `open_issues` is the tracker.
fn ledger_probe_with(receipts: Vec<Value>, filed: Value, open_issues: Value) -> Value {
    let commits = vec![
        ledger_commit(1, WEB_API, "00:00", "one", "src/a.rs"),
        ledger_commit(2, "dev@example.com", "00:30", "two", "src/a.rs"),
        ledger_commit(3, WEB_API, "04:00", "three", "src/a.rs"),
        ledger_commit(4, WEB_API, "04:30", "four", "src/a.rs"),
        ledger_commit(5, WEB_API, "05:00", "five", "src/a.rs"),
        ledger_commit(
            6,
            "dev@example.com",
            "07:00",
            "six: Tests have NOT been compiled or executed",
            "src/b.rs",
        ),
        ledger_commit(7, WEB_API, "11:00", "seven", "src/a.rs"),
        ledger_commit(8, WEB_API, "11:30", "eight", "docs/x.md"),
    ];
    let scenario = json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"receipt_ledger": [{
            "commits": commits, "receipts": receipts, "now": "2026-09-24T12:00:00+00:00",
            "filed": filed, "open_issues": open_issues,
        }]},
    });
    evaluate(&scenario)["probe_results"]["receipt_ledger"][0].clone()
}

/// Validation Path rule 3: a no-compile-path commit gets a receipt within 2 h, and no
/// green receipt after 6 h means one P0 naming it. A red elsewhere blocks instead of
/// multiplying P0s; the red's own bead covers it.
#[test]
fn rule3_ledger_lists_overdue_commits_and_escalates_after_six_hours() {
    let probe = ledger_probe(vec![
        run_receipt(2, "01:00", "green", None),
        run_receipt(4, "09:00", "red", Some(4)),
    ]);
    let ledger = &probe["ledger"];
    let statuses: Vec<(String, String)> = ledger["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| {
            (
                r["sha"].as_str().expect("sha")[..2].to_owned(),
                r["status"].as_str().expect("status").to_owned(),
            )
        })
        .collect();
    let expected: Vec<(String, String)> = [
        ("01", "green"),
        ("03", "blocked"),
        ("04", "red"),
        ("05", "escalate"),
        ("06", "overdue"),
        ("07", "pending"),
    ]
    .into_iter()
    .map(|(s, st)| (s.to_owned(), st.to_owned()))
    .collect();
    assert_eq!(statuses, expected, "{ledger:#}");
    assert_eq!(
        ledger["owed"], 6,
        "a plain dev commit and a docs-only commit owe nothing"
    );
    assert_eq!(ledger["green_within_2h"], 1);
    assert_eq!(ledger["rows"][0]["latency_h"], 1.0);
    assert_eq!(ledger["rows"][1]["blocked_by"], json!([sha(4)]));
    assert_eq!(ledger["overdue"], json!([sha(6)]));
    assert_eq!(ledger["escalate"], json!([sha(5)]));
    let payloads = probe["payloads"].as_array().expect("payloads");
    assert_eq!(payloads.len(), 1);
    let title = payloads[0]["title"].as_str().expect("title");
    assert!(
        title.starts_with(&format!(
            "[main-watchdog] NO GREEN RECEIPT after 6 h: {}",
            &sha(5)[..9]
        )),
        "{title}"
    );
    assert!(title.contains(WEB_API), "{title}");
    assert_eq!(payloads[0]["priority"], 0);
    assert_eq!(payloads[0]["parent"], "asupersync-bi2462.147");

    // Negative twin: a later all-green run covers everything, so nothing is owed.
    let healed = ledger_probe(vec![
        run_receipt(2, "01:00", "green", None),
        run_receipt(4, "09:00", "red", Some(4)),
        run_receipt(8, "11:45", "green", None),
    ]);
    assert_eq!(healed["ledger"]["escalate"], json!([]));
    assert_eq!(healed["ledger"]["overdue"], json!([]));
    assert_eq!(healed["payloads"], json!([]));
    assert!(
        healed["ledger"]["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .all(|r| r["status"] == "green"),
        "{healed:#}"
    );
}

/// One chronic known red must not keep every later commit escalated forever: a run
/// whose red lanes fail only through known reds (each with its own bead) covers its
/// commits. A new red or a lane without evidence does not. A covered escalation gets
/// its receipt once, and only an open, unassigned bead is closed.
#[test]
fn a_run_red_only_through_known_reds_covers_and_closes_its_escalations() {
    let known_red_only = || {
        let mut lane = run_receipt(8, "11:45", "red", None);
        lane["lane"] = json!("targeted-lib");
        lane["still_red"] = json!({"asupersync (lib test)": "asupersync-bi2462.147.4"});
        lane
    };
    // .92 is already closed, so it is not among the open issues.
    let mut filed = json!({});
    filed[sha(3)] = json!("asupersync-bi2462.147.91");
    filed[sha(5)] = json!("asupersync-bi2462.147.90");
    filed[sha(7)] = json!("asupersync-bi2462.147.92");
    let open_issues = json!([
        {"id": "asupersync-bi2462.147.90", "status": "open"},
        {"id": "asupersync-bi2462.147.91", "status": "in_progress", "assignee": "SomeAgent"},
    ]);
    let probe = |extra: Option<Value>| {
        let mut receipts = vec![
            run_receipt(2, "01:00", "green", None),
            run_receipt(4, "09:00", "red", Some(4)),
            run_receipt(8, "11:45", "green", None),
            known_red_only(),
        ];
        receipts.extend(extra);
        ledger_probe_with(receipts, filed.clone(), open_issues.clone())
    };
    let greens = |probe: &Value| {
        probe["ledger"]["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .filter(|r| r["status"] == "green")
            .count()
    };

    let covered = probe(None);
    assert_eq!(greens(&covered), 6, "{covered:#}");
    assert_eq!(covered["ledger"]["rows"][3]["receipt_head"], json!(sha(8)));
    let closures = &covered["closures"];
    assert_eq!(
        closures["reported"],
        json!([
            {"bead": "asupersync-bi2462.147.91", "sha": sha(3), "closed": false},
            {"bead": "asupersync-bi2462.147.90", "sha": sha(5), "closed": true},
        ]),
        "{closures:#}"
    );
    let argv: Vec<Vec<String>> =
        serde_json::from_value(closures["commands"].clone()).expect("commands");
    let commands: Vec<&[String]> = argv.iter().map(|call| br_args(call)).collect();
    let verbs: Vec<(&str, &str)> = commands
        .iter()
        .map(|c| (c[0].as_str(), c[1].as_str()))
        .collect();
    assert_eq!(
        verbs,
        [
            ("comments", "add"),
            ("comments", "add"),
            ("close", "asupersync-bi2462.147.90"),
        ],
        "{closures:#}"
    );
    assert_eq!(commands[0][2], "asupersync-bi2462.147.91");
    assert_eq!(
        commands[2][3],
        format!("covered at {} (main watchdog)", &sha(8)[..9])
    );
    assert_eq!(
        closures["filed"],
        json!({}),
        "covered commits are reported once; an already closed bead is only forgotten"
    );

    let mut new_red = run_receipt(8, "11:45", "red", Some(7));
    new_red["new_red"] = json!(["asupersync (test \"alpha_native\")"]);
    let mut no_evidence = run_receipt(8, "11:45", "no-evidence", None);
    no_evidence["lane"] = json!("clippy-default");
    for (name, extra) in [("new red", new_red), ("no evidence", no_evidence)] {
        let uncovered = probe(Some(extra));
        assert_eq!(greens(&uncovered), 1, "{name}: {uncovered:#}");
        assert_eq!(uncovered["closures"]["reported"], json!([]), "{name}");
        assert_eq!(uncovered["closures"]["commands"], json!([]), "{name}");
        assert_eq!(uncovered["closures"]["filed"], filed, "{name}");
    }
}

const DEV: &str = "dev@example.com";

/// Runs `body` in Python with the script loaded as `w`, and returns the JSON it prints.
fn python(body: &str) -> Value {
    let prelude = r#"
import datetime as dt, importlib.util, json, os, pathlib, subprocess, tempfile
from unittest.mock import patch
spec = importlib.util.spec_from_file_location("main_watchdog", "scripts/main_watchdog.py")
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
"#;
    let output = Command::new("python3")
        .arg("-c")
        .arg(format!("{prelude}{body}"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("python3 must run the probe");
    assert!(
        output.status.success(),
        "probe failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("the probe prints JSON")
}

fn check_lane() -> Value {
    json!({"id": "check-default", "kind": "build", "argv": ["cargo", "check", "--all-targets"]})
}

fn test_lane(id: &str, argv: &[&str], targets: &[&str]) -> Value {
    json!({"id": id, "kind": "test", "argv": argv, "expected_targets": targets})
}

/// The receipts of one run of `lanes` at commit `head`, as the engine writes them.
fn run_at(head: u8, state: &Value, lanes: &[(Value, String)]) -> Value {
    let mut logs = serde_json::Map::new();
    for (lane, log) in lanes {
        let id = lane["id"].as_str().expect("lane id").to_owned();
        logs.insert(id, json!({sha(head): {"log": log}}));
    }
    evaluate(&json!({
        "plan": {
            "commits": [commit(head, DEV, "head")],
            "lanes": lanes.iter().map(|(lane, _)| lane).collect::<Vec<_>>(),
        },
        "state": state,
        "now": "2026-09-24T11:00:00+00:00",
        "lane_logs": logs,
    }))
}

/// What the ledger says about commit 1, which owes `owed` and landed twelve hours ago, after a
/// run at the later commit `head`. Its bead is `asupersync-b1`.
fn answer(receipts: &Value, head: u8, owed: &Value, gaps: &Value) -> Value {
    let mut landed = ledger_commit(1, WEB_API, "00:00", "one", "src/a.rs");
    landed["owed"] = owed.clone();
    let scenario = json!({
        "plan": {"commits": [commit(1, DEV, "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"receipt_ledger": [{
            "commits": [landed, ledger_commit(head, DEV, "10:00", "head", "docs/x.md")],
            "receipts": receipts,
            "now": "2026-09-24T12:00:00+00:00",
            "filed": {sha(1): "asupersync-b1"},
            "gaps": gaps,
            "open_issues": [{"id": "asupersync-b1", "status": "open"}],
        }]},
    });
    evaluate(&scenario)["probe_results"]["receipt_ledger"][0].clone()
}

fn commands(probe: &Value) -> Vec<Vec<String>> {
    serde_json::from_value(probe["closures"]["commands"].clone()).expect("recorded br calls")
}

/// A green run closed the bead of every earlier commit, whatever it had run: one run at HEAD
/// could close 54 beads with none of their targets executed (bi2462.147.212.1).
#[test]
fn a_green_run_answers_only_a_commit_whose_targets_it_ran() {
    let check = || (check_lane(), build_green());
    let gated_check = || {
        let argv = ["cargo", "check", "--all-targets", "--features", "tls"];
        (
            json!({"id": "check-features", "kind": "build", "argv": argv}),
            build_green(),
        )
    };
    let target = |argv: &[&str], name: &str| {
        (
            test_lane("targeted-tests[default]", argv, &[name]),
            test_green(name, 2),
        )
    };
    let alpha = || target(&["cargo", "test", "--test", "alpha_native"], "alpha_native");
    let unit = |features: &str, module: &str| {
        let argv = ["cargo", "test", "--features", features, "--lib"];
        (
            test_lane("lib-all", &argv, &["lib"]),
            lib_log(&[(&format!("{module}::tests::works"), true)], 0),
        )
    };
    let member = || {
        let argv = ["cargo", "test", "-p", "asupersync-zstd"];
        let lane = test_lane("targeted-crate[asupersync-zstd]", &argv, &[]);
        (lane, lib_log(&[("frame::tests::works", true)], 0))
    };
    let gated = json!({"src_features": ["tls"], "lib_filters": ["tls::acceptor"]});
    let postgres =
        json!({"groups": {"": ["pg_native"]}, "env_gated": {"pg_native": ["REAL_POSTGRES_TESTS"]}});
    let cases = [
        (
            "the run left out the target",
            json!({"groups": {"": ["alpha_native"]}}),
            vec![
                check(),
                target(&["cargo", "test", "--test", "beta_native"], "beta_native"),
            ],
            vec!["test target alpha_native"],
        ),
        (
            "the run passed the target",
            json!({"groups": {"": ["alpha_native"]}}),
            vec![check(), alpha()],
            vec![],
        ),
        (
            "the target needs a feature that the lane lacked",
            json!({"groups": {"tls": ["alpha_native"]}}),
            vec![check(), alpha()],
            vec!["test target alpha_native"],
        ),
        (
            "tests alone, without the default check",
            json!({"groups": {"": ["alpha_native"]}}),
            vec![alpha()],
            vec!["check-default"],
        ),
        (
            "a gated module, and neither a check nor unit tests with its feature",
            gated.clone(),
            vec![check(), unit("test-internals", "tls::acceptor")],
            vec!["a check with feature tls", "unit tests of tls::acceptor"],
        ),
        (
            "a gated module, and unit tests of another one",
            gated.clone(),
            vec![check(), gated_check(), unit("tls", "net::tcp")],
            vec!["unit tests of tls::acceptor"],
        ),
        (
            "a gated module, checked and tested with its feature",
            gated,
            vec![check(), gated_check(), unit("tls", "tls::acceptor")],
            vec![],
        ),
        (
            "a member crate without its lane",
            json!({"crates": ["asupersync-zstd"]}),
            vec![check(), alpha()],
            vec!["tests of crate asupersync-zstd"],
        ),
        (
            "a member crate with its lane",
            json!({"crates": ["asupersync-zstd"]}),
            vec![check(), member()],
            vec![],
        ),
        (
            "a file that nothing compiles",
            json!({"groups": {"": ["alpha_native"]}, "unmapped": ["src/orphan.rs (no crate root reaches it)"]}),
            vec![check(), alpha()],
            vec!["a lane for src/orphan.rs (no crate root reaches it)"],
        ),
        (
            "paths that map to nothing",
            json!({}),
            vec![check(), alpha()],
            vec!["a lane for the paths of this commit"],
        ),
        (
            "a service test that had no service",
            postgres.clone(),
            vec![
                check(),
                target(&["cargo", "test", "--test", "pg_native"], "pg_native"),
            ],
            vec!["test target pg_native with REAL_POSTGRES_TESTS"],
        ),
        (
            "a service test with its service",
            postgres,
            vec![
                check(),
                target(
                    &[
                        "env",
                        "REAL_POSTGRES_TESTS=true",
                        "cargo",
                        "test",
                        "--test",
                        "pg_native",
                    ],
                    "pg_native",
                ),
            ],
            vec![],
        ),
        (
            "a module without unit tests",
            json!({"lib_filters": ["util::table"], "lib_untested": ["util::table"]}),
            vec![check()],
            vec![],
        ),
    ];
    for (name, owed, lanes, missing) in cases {
        let run = run_at(9, &json!({"known_reds": {}}), &lanes);
        for lane in run["receipts"].as_array().expect("receipts") {
            assert_eq!(lane["verdict"], "green", "{name}: {lane:#}");
        }
        let probe = answer(&run["receipts"], 9, &owed, &json!({}));
        let calls = commands(&probe);
        let comment = &br_args(&calls[0])[4];
        if missing.is_empty() {
            assert_eq!(
                probe["closures"]["reported"],
                json!([{"bead": "asupersync-b1", "sha": sha(1), "closed": true}]),
                "{name}: {probe:#}"
            );
            assert_eq!(br_args(&calls[1])[..2], ["close", "asupersync-b1"]);
            assert_eq!(
                comment
                    .contains("Without a unit test, so answered by the checks alone: util::table"),
                name == "a module without unit tests",
                "{name}: {comment}"
            );
            continue;
        }
        assert_eq!(
            probe["closures"]["reported"],
            json!([]),
            "{name}: {probe:#}"
        );
        assert_eq!(calls.len(), 1, "{name}: only a comment: {calls:?}");
        assert!(
            comment.contains(&format!("did not show {}.", missing.join("; "))),
            "{name}: the comment names what is missing: {comment}"
        );
        assert_eq!(
            probe["closures"]["filed"],
            json!({sha(1): "asupersync-b1"}),
            "{name}"
        );
        // The next run that shows no more adds no second comment.
        let again = answer(&run["receipts"], 9, &owed, &probe["closures"]["gaps"]);
        assert_eq!(commands(&again), Vec::<Vec<String>>::new(), "{name}");
    }
}

/// While a unit test is skipped, the lane is not green. It still decides its batch, and answers
/// every commit but those that touch the skipped module.
#[test]
fn a_lib_run_with_a_skip_list_is_partial() {
    let mut lane = test_lane(
        "lib-all",
        &["cargo", "test", "--lib", "--", "--skip", "net::slow"],
        &["lib"],
    );
    lane["lib_skips"] = json!({"net::slow": "hangs, asupersync-b7"});
    let log = lib_log(&[("net::fast::tests::works", true)], 3);
    let run = run_at(
        9,
        &json!({"known_reds": {}}),
        &[(check_lane(), build_green()), (lane, log)],
    );
    let lib = receipt(&run, "lib-all");
    assert_eq!(lib["verdict"], "partial", "{lib:#}");
    assert!(
        lib["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("net::slow")),
        "{lib:#}"
    );
    assert_eq!(run["state"]["last_covered"], sha(9), "{run:#}");
    for (module, missing) in [
        ("net::fast", None),
        ("net::slow", Some("unit tests of net::slow (skipped)")),
        ("net", Some("unit tests of net (skipped)")),
    ] {
        let probe = answer(
            &run["receipts"],
            9,
            &json!({"lib_filters": [module]}),
            &json!({}),
        );
        let row = &probe["ledger"]["rows"][0];
        match missing {
            None => assert_eq!(row["status"], "green", "{module}: {row:#}"),
            Some(missing) => assert_eq!(row["missing"], json!([missing]), "{module}: {row:#}"),
        }
    }
}

type Panics<'a> = &'a [(&'a str, &'a str)];

/// The log of `alpha_native` whose tests all fail, each with its panics (place, message).
fn panics_log(tests: &[(&str, Panics<'_>)]) -> String {
    let mut log = target_header("alpha_native") + &format!("running {} tests\n", tests.len());
    for (name, _) in tests {
        log.push_str(&format!("test {name} ... FAILED\n"));
    }
    log.push_str("\nfailures:\n\n");
    for (name, panics) in tests {
        log.push_str(&format!("---- {name} stdout ----\n\n"));
        for (place, message) in *panics {
            log.push_str(&format!(
                "thread '{name}' (77) panicked at {place}:5:\n{message}\nnote: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n"
            ));
        }
        log.push('\n');
    }
    log + &format!(
        "\ntest result: FAILED. 0 passed; {} failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n  Remote command finished: exit=101 in 1000ms\n",
        tests.len()
    )
}

/// The short format of rustc and clippy prints no lint name, only the message.
fn lint_log(lints: &[(&str, &str)]) -> String {
    let mut log = String::new();
    for (place, message) in lints {
        log.push_str(&format!("{place}:9: error: {message}\n"));
    }
    log + "error: could not compile `asupersync` (lib) due to 1 previous error\n  Remote command finished: exit=101 in 1000ms\n"
}

/// `lane` is red with `first` at commit 1, which has a bead, and with `second` at commit 2.
/// `check-default` is green at both, so only this lane decides whether the run answers a commit.
fn second_run(lane: &Value, first: &str, second: &str, legacy: bool) -> Value {
    let id = lane["id"].as_str().expect("lane id");
    let before = run_at(
        1,
        &json!({"known_reds": {}}),
        &[(lane.clone(), first.to_owned())],
    );
    let mut state = before["state"].clone();
    for entry in state["known_reds"][id]
        .as_object_mut()
        .expect("known reds")
        .values_mut()
    {
        entry["bead"] = json!("asupersync-known");
        if legacy {
            let entry = entry.as_object_mut().expect("entry");
            entry.remove("forms");
            entry.remove("key");
        }
    }
    evaluate(&json!({
        "plan": {"commits": [commit(2, DEV, "two")], "since": sha(1), "lanes": [check_lane(), lane]},
        "state": state,
        "now": "2026-09-24T11:00:00+00:00",
        "lane_logs": {
            "check-default": {sha(1): {"log": build_green()}, sha(2): {"log": build_green()}},
            id: {sha(1): {"log": first, "client_exit": 101}, sha(2): {"log": second, "client_exit": 101}},
        },
    }))
}

/// A known red used to cover every other failure of the same test and of the same crate target,
/// and the run counted as proof for the commit that caused it. 871 of 1,547 hash pins were
/// stale then, and default clippy was red, so new ones of both kinds stayed unseen.
#[test]
fn a_known_red_that_fails_in_another_way_is_new() {
    let tests = test_lane(
        "targeted-tests[default]",
        &["cargo", "test", "--test", "alpha_native"],
        &["alpha_native"],
    );
    let clippy = json!({"id": "clippy-default", "kind": "build", "argv": ["cargo", "clippy"]});
    let place = "tests/alpha_native.rs:12";
    let (a, b) = (
        (place, "pin of a.rs is stale"),
        (place, "pin of b.rs is stale"),
    );
    let echo = ("tests/alpha_native.rs:40", "Disconnected");
    let unused = ("src/a.rs:10", "unused variable: `x`");
    let cases = [
        (
            "the same failure",
            &tests,
            panics_log(&[("t1", &[a])]),
            panics_log(&[("t1", &[a])]),
            None,
        ),
        (
            "the same failure on another line, port and address, after another time",
            &tests,
            panics_log(&[(
                "t1",
                &[(
                    place,
                    "127.0.0.1:4711 gave no answer after 12 ms (0xdead10cc)",
                )],
            )]),
            panics_log(&[(
                "t1",
                &[(
                    "tests/alpha_native.rs:99",
                    "127.0.0.1:58220 gave no answer after 1.5 s (0xbeef01)",
                )],
            )]),
            None,
        ),
        (
            "another message in the same test",
            &tests,
            panics_log(&[("t1", &[a])]),
            panics_log(&[("t1", &[b])]),
            Some("alpha_native::t1 [tests/alpha_native.rs: pin of b.rs is stale]"),
        ),
        (
            "another panic before the same last one",
            &tests,
            panics_log(&[("t1", &[a, echo])]),
            panics_log(&[("t1", &[b, echo])]),
            Some("alpha_native::t1 [tests/alpha_native.rs: pin of b.rs is stale]"),
        ),
        (
            "a second test in the same target",
            &tests,
            panics_log(&[("t1", &[a])]),
            panics_log(&[("t1", &[a]), ("t2", &[a])]),
            Some("alpha_native::t2"),
        ),
        (
            "a second lint in a library that is red already",
            &clippy,
            lint_log(&[unused]),
            lint_log(&[unused, ("src/b.rs:11", "unnested or-patterns")]),
            Some("asupersync (lib) [src/b.rs: unnested or-patterns]"),
        ),
    ];
    let checks_only = json!({"lib_filters": ["a"], "lib_untested": ["a"]});
    for (name, lane, first, second, new) in cases {
        let run = second_run(lane, &first, &second, false);
        let red = receipt(&run, lane["id"].as_str().expect("lane id"));
        assert_eq!(red["verdict"], "red", "{name}: {red:#}");
        assert_eq!(
            red["new_red"],
            new.map_or(Value::Null, |new| json!([new])),
            "{name}: {red:#}"
        );
        let payloads = run["bead_payloads"].as_array().expect("payloads");
        assert_eq!(payloads.len(), usize::from(new.is_some()), "{name}");
        if new.is_some() {
            assert_eq!(red["culprit"], sha(2), "{name}: {red:#}");
        }
        let probe = answer(&run["receipts"], 2, &checks_only, &json!({}));
        assert_eq!(
            probe["ledger"]["rows"][0]["status"] == "green",
            new.is_none(),
            "{name}: a run with a new red answers no commit: {probe:#}"
        );
    }

    // One of two known panics no longer occurs: the test is still red, and the receipt says so.
    let run = second_run(
        &tests,
        &panics_log(&[("t1", &[a, b])]),
        &panics_log(&[("t1", &[a])]),
        false,
    );
    let red = receipt(&run, "targeted-tests[default]");
    assert_eq!(red["new_red"], Value::Null, "{red:#}");
    assert_eq!(
        red["gone"],
        json!(["tests/alpha_native.rs: pin of b.rs is stale"])
    );

    // A state file from before the failures were recorded cannot say whether this is the known
    // one. No bead is filed on a guess, and the run answers no commit.
    let log = panics_log(&[("t1", &[a])]);
    let run = second_run(&tests, &log, &log, true);
    let red = receipt(&run, "targeted-tests[default]");
    assert_eq!(
        red["unidentified_red"],
        json!(["alpha_native::t1"]),
        "{red:#}"
    );
    assert_eq!(run["bead_payloads"], json!([]), "{run:#}");
    let probe = answer(&run["receipts"], 2, &checks_only, &json!({}));
    assert_ne!(probe["ledger"]["rows"][0]["status"], "green", "{probe:#}");
}

/// Under the stricter rule one run could file hundreds of beads.
#[test]
fn many_unanswered_commits_share_one_bead_and_none_counts_before_the_ledger_starts() {
    let result = python(
        r#"
web = "35050222+Dicklesworthstone@users.noreply.github.com"
now = dt.datetime(2026, 9, 24, 12, tzinfo=dt.timezone.utc)

def escalate(state, count, hours_old, runs=1):
    filed, asked = [], []
    landed = (now - dt.timedelta(hours=hours_old)).isoformat()
    commits = [{"sha": "%040x" % n, "author_name": "a", "author_email": web, "committed_at": landed, "subject": f"c{n}",
                "message": f"c{n}", "paths": ["src/a.rs"], "beads": [], "is_merge": False} for n in range(1, count + 1)]
    def file_bead(payload):
        filed.append(payload)
        return f"asupersync-b{len(filed)}"
    with patch.object(w, "ledger_commits", lambda since, until: asked.append(since) or commits), \
         patch.object(w, "open_tracker_issues", lambda: []), patch.object(w, "file_bead", file_bead), \
         patch.object(w, "git", side_effect=AssertionError("unexpected git access")):
        for _ in range(runs):
            w.escalate_overdue_receipts(state, pathlib.Path("no-receipts.jsonl"), now, True)
    named = sum(f"`{c['sha']}`" in payload["description"] for payload in filed for c in commits)
    return {"beads": len(filed), "named": named, "asked": asked, "state": sorted(set(state.get("receipt_escalations", {}).values())),
            "recorded": len(state.get("receipt_escalations", {}))}

print(json.dumps({
    "no ledger_since": escalate({}, 30, 12),
    "thirty": escalate({"ledger_since": "base"}, 30, 12, runs=2),
    "ten": escalate({"ledger_since": "base"}, 10, 12),
    "young": escalate({"ledger_since": "base"}, 30, 5),
}))
"#,
    );
    assert_eq!(
        result["no ledger_since"],
        json!({"beads": 0, "named": 0, "asked": [], "state": [], "recorded": 0})
    );
    assert_eq!(
        result["thirty"],
        json!({"beads": 1, "named": 30, "asked": ["base", "base"], "state": ["asupersync-b1"], "recorded": 30}),
        "one bead that names each commit, and the second run files no other"
    );
    assert_eq!(result["ten"]["beads"], 10, "{result:#}");
    assert_eq!(result["young"]["beads"], 0, "{result:#}");
}

#[test]
fn every_batch_runs_the_whole_library_suite() {
    let result = python(
        r#"
def lanes(src_features, skips):
    mapped = {"groups": {}, "lib_filters": ["net::tcp"], "unmapped": [], "src_features": src_features, "env_gated": {}, "crates": []}
    with patch.object(w, "targeted_tests", return_value=mapped), patch.object(w, "LIB_SKIPS", skips), \
         patch.object(w, "git", side_effect=AssertionError("unexpected git access")):
        planned, _ = w.build_lanes("0" * 40, ["src/net/tcp.rs"], 2, False)
    return {lane["id"]: lane for lane in planned if "lib" in lane["id"] and lane["kind"] == "test"}

print(json.dumps([lanes([], {}), lanes(["tls"], {}), lanes([], {"net::slow": "hangs, asupersync-b7"})]))
"#,
    );
    // The first three arguments set the environment of the build.
    let command = |plan: usize, lane: &str| -> Vec<String> {
        let argv = result[plan][lane]["argv"].as_array().expect("argv");
        argv[3..]
            .iter()
            .map(|arg| arg.as_str().expect("argument").to_owned())
            .collect()
    };
    let whole = [
        "cargo",
        "test",
        "-j",
        "2",
        "-p",
        "asupersync",
        "--features",
        "test-internals",
        "--lib",
        "--no-fail-fast",
    ];
    for (plan, lanes) in [
        (0, vec!["lib-all"]),
        (1, vec!["lib-all", "targeted-lib"]),
        (2, vec!["lib-all"]),
    ] {
        let planned = result[plan].as_object().expect("lanes");
        assert_eq!(
            planned.keys().collect::<Vec<_>>(),
            lanes,
            "without a gated module, a second lane would repeat a part of the first"
        );
    }
    assert_eq!(command(0, "lib-all"), whole);
    assert_eq!(command(1, "lib-all"), whole);
    assert!(
        command(1, "targeted-lib")
            .iter()
            .any(|arg| arg.split(',').any(|feature| feature == "tls")),
        "{result:#}"
    );
    let skipping: Vec<&str> = whole
        .into_iter()
        .chain(["--", "--skip", "net::slow"])
        .collect();
    assert_eq!(command(2, "lib-all"), skipping);
    // The same passing log: green, and "partial" as soon as the lane skips something.
    let log = || lib_log(&[("net::x::tests::works", true)], 0);
    for (plan, verdict) in [(0, "green"), (2, "partial")] {
        let lane = result[plan]["lib-all"].clone();
        let run = run_at(9, &json!({"known_reds": {}}), &[(lane, log())]);
        assert_eq!(receipt(&run, "lib-all")["verdict"], verdict, "{run:#}");
    }

    // A new red is bisected with its own test, not with the whole suite.
    let red = lib_log(&[("net::x::tests::new_red", false)], 0);
    let run = evaluate(&json!({
        "plan": {
            "commits": [commit(1, DEV, "one"), commit(2, DEV, "two")],
            "lanes": [test_lane("lib-all", &whole, &["lib"])],
        },
        "lane_logs": {"lib-all": {
            sha(1): {"log": lib_log(&[("net::x::tests::new_red", true)], 0)},
            sha(2): {"log": red},
        }},
    }));
    let lib = receipt(&run, "lib-all");
    assert_eq!(lib["culprit"], sha(2), "{run:#}");
    assert_eq!(
        lib["bisect_probes"][0]["command"],
        format!("{} -- net::x::tests::new_red --exact", whole.join(" "))
    );
}

/// One run of `rows` on that day of September, with the state that the run before it left.
fn periodic_run(
    state: &Value,
    day: u8,
    rows: &Value,
    limit: Option<u8>,
    logs: &[(&str, String)],
) -> Value {
    let logs: serde_json::Map<String, Value> = logs
        .iter()
        .map(|(lane, log)| ((*lane).to_owned(), json!({sha(9): {"log": log}})))
        .collect();
    evaluate(&json!({
        "plan": {"commits": [commit(9, DEV, "head")], "lanes": []},
        "state": state,
        "now": format!("2026-09-{day:02}T00:00:00+00:00"),
        "lane_logs": logs,
        "periodic": {"rows": rows, "limit": limit},
    }))
}

fn lanes_of(run: &Value, part: &str) -> Vec<String> {
    run["periodic"][part]
        .as_array()
        .expect("a list")
        .iter()
        .map(|row| {
            let name = row.get("lane").unwrap_or(row);
            name.as_str().expect("lane name").to_owned()
        })
        .collect()
}

#[test]
fn a_periodic_lane_runs_when_it_is_due_and_is_named_when_it_is_late() {
    let rows = json!([
        {"id": "weekly", "argv": ["cargo", "check"], "every": 168, "kind": "build"},
        {"id": "daily", "argv": ["cargo", "test"], "every": 24, "kind": "test",
         "expected_targets": ["alpha_native"], "min_passed": 2},
    ]);
    let green = [
        ("weekly", build_green()),
        ("daily", test_green("alpha_native", 2)),
    ];
    let first = periodic_run(&json!({"known_reds": {}}), 1, &rows, None, &green);
    assert_eq!(
        lanes_of(&first, "receipts"),
        ["daily", "weekly"],
        "never run, so due: {first:#}"
    );
    assert_eq!(lanes_of(&first, "overdue"), [""; 0]);

    let second = periodic_run(&first["state"], 2, &rows, None, &green);
    assert_eq!(lanes_of(&second, "receipts"), ["daily"], "{second:#}");

    // Seven days on both are due. A run takes at most `limit` of them, and names the rest.
    let eighth = periodic_run(&second["state"], 8, &rows, Some(1), &green);
    assert_eq!(lanes_of(&eighth, "receipts"), ["daily"], "{eighth:#}");
    assert_eq!(lanes_of(&eighth, "waiting"), ["weekly"]);
    assert_eq!(
        lanes_of(&eighth, "overdue"),
        [""; 0],
        "due today, late only after another day"
    );
    let tenth = periodic_run(&eighth["state"], 10, &rows, Some(1), &green);
    assert_eq!(lanes_of(&tenth, "overdue"), ["weekly"], "{tenth:#}");
    assert_eq!(
        tenth["periodic"]["overdue"][0]["last_run"], "2026-09-01T00:00:00+00:00",
        "{tenth:#}"
    );

    // Refused, or too few tests: the lane did not run, is not green, and stays due.
    for (name, logs, verdict) in [
        ("refused", vec![], "deferred"),
        (
            "too few tests",
            vec![("daily", test_green("alpha_native", 1))],
            "no-evidence",
        ),
    ] {
        let run = periodic_run(&first["state"], 2, &rows, None, &logs);
        assert_eq!(
            run["periodic"]["receipts"][0]["verdict"], verdict,
            "{name}: {run:#}"
        );
        assert_eq!(
            run["state"]["periodic"]["daily"], first["state"]["periodic"]["daily"],
            "{name}"
        );
        assert_eq!(run["periodic"]["bead_payloads"], json!([]), "{name}");
    }
}

/// One broken line of the library turns every row of the feature matrix red: one bead. It is
/// not filed again, and closes when the rows are green.
#[test]
fn red_periodic_lanes_file_one_bead_which_a_green_run_closes() {
    let row = |id: &str| json!({"id": id, "argv": ["cargo", "check", "--features", id], "every": 24, "kind": "build", "target_dir": "matrix"});
    let rows = json!([row("kafka"), row("mysql")]);
    let logs = |log: String| [("kafka", log.clone()), ("mysql", log)];
    let red = || lint_log(&[("src/a.rs:10", "unused variable: `x`")]);
    let green = periodic_run(
        &json!({"known_reds": {}}),
        1,
        &rows,
        None,
        &logs(build_green()),
    );
    let first = periodic_run(&green["state"], 2, &rows, None, &logs(red()));
    let payloads = first["periodic"]["bead_payloads"]
        .as_array()
        .expect("payloads");
    assert_eq!(payloads.len(), 1, "{first:#}");
    let (title, text) = (
        payloads[0]["title"].as_str().expect("title"),
        payloads[0]["description"].as_str().expect("description"),
    );
    assert!(
        title.contains("PERIODIC RED") && title.contains("+1") && title.contains("unused variable"),
        "{title}"
    );
    for part in [
        "`kafka`",
        "`mysql`",
        "cargo check --features mysql",
        &format!("green at `{}`", &sha(9)[..9]),
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }

    let mut state = first["state"].clone();
    for lane in ["kafka", "mysql"] {
        for entry in state["known_reds"][lane]
            .as_object_mut()
            .expect("known reds")
            .values_mut()
        {
            entry["bead"] = json!("asupersync-p1");
        }
    }
    let same = periodic_run(&state, 3, &rows, None, &logs(red()));
    assert_eq!(same["periodic"]["bead_payloads"], json!([]), "{same:#}");
    assert_eq!(
        same["periodic"]["receipts"][0]["still_red"],
        json!({"asupersync (lib)": "asupersync-p1"})
    );
    // With one of the two green the bead stays open.
    let half = [("kafka", build_green()), ("mysql", red())];
    let half = periodic_run(&same["state"], 4, &rows, None, &half);
    let closed = |run: &Value| -> Vec<Value> {
        run["bead_heals"]
            .as_array()
            .expect("heals")
            .iter()
            .map(|heal| heal["close"].clone())
            .collect()
    };
    assert_eq!(closed(&half), [json!(false)], "{half:#}");
    let healed = periodic_run(&half["state"], 5, &rows, None, &logs(build_green()));
    assert_eq!(closed(&healed), [json!(true)], "{healed:#}");
    assert_eq!(healed["state"]["known_reds"], json!({}));

    // It says nothing about what a commit touched, so it neither answers nor blocks one.
    let mut receipts = run_at(
        9,
        &json!({"known_reds": {}}),
        &[(check_lane(), build_green())],
    )["receipts"]
        .clone();
    let mut periodic = first["periodic"]["receipts"][0].clone();
    periodic["recorded_at"] = receipts[0]["recorded_at"].clone();
    receipts.as_array_mut().expect("receipts").push(periodic);
    let owed = json!({"lib_filters": ["a"], "lib_untested": ["a"]});
    let probe = answer(&receipts, 9, &owed, &json!({}));
    assert_eq!(probe["ledger"]["rows"][0]["status"], "green", "{probe:#}");
}

/// The suite's own summary decides, but only one of this run and of this commit.
#[test]
fn a_suite_row_takes_its_verdict_from_the_summary_of_this_run() {
    let rows = json!([{"id": "suite[demo]", "argv": ["scripts/run_all_e2e.sh", "--suite", "demo"], "every": 24}]);
    let summary = |changes: Value| {
        let mut summary = json!({
            "status": "passed", "failure_class": "none", "commit": sha(9), "overlay_paths": [],
            "tests_passed": 5, "tests_failed": 0, "failed_scenarios": [], "expected_red": [], "not_run": [],
        });
        for (key, value) in changes.as_object().expect("changes") {
            summary[key] = value.clone();
        }
        summary
    };
    let waits =
        json!([{"scenario_id": "E2E-DEMO-02", "reason": "no docker", "waits_for": "a worker"}]);
    let cases = [
        (
            "passed",
            json!({"result": "PASS", "summary": summary(json!({}))}),
            "green",
            "passed, 0 expected red",
        ),
        (
            "an expected red is listed on its own",
            json!({"result": "PASS", "summary": summary(json!({"expected_red": [{"scenario_id": "E2E-DEMO-03", "bead_id": "asupersync-b3"}]}))}),
            "green",
            "passed, 1 expected red",
        ),
        (
            "a machine is missing",
            json!({"result": "INCOMPLETE", "summary": summary(json!({"status": "failed", "failure_class": "not_run", "not_run": waits}))}),
            "partial",
            "0 failed, but not run: E2E-DEMO-02 (no docker)",
        ),
        (
            "a scenario failed",
            json!({"result": "FAIL", "errors": {"E2E-DEMO-01": ["exit 0 for an empty log"]},
                   "summary": summary(json!({"status": "failed", "failure_class": "test_failure", "tests_failed": 1, "failed_scenarios": ["E2E-DEMO-01"]}))}),
            "red",
            "suite failure",
        ),
        (
            "no summary",
            json!({"result": "FAIL", "reason": "no summary of this run"}),
            "no-evidence",
            "not run: no summary of this run",
        ),
        (
            "ended at its time limit, without a summary",
            json!({"result": "TIMEOUT", "reason": "no summary of this run"}),
            "red",
            "suite failure",
        ),
        (
            "a summary of another commit",
            json!({"result": "PASS", "summary": summary(json!({"commit": sha(8)}))}),
            "no-evidence",
            "not run: the suite tested",
        ),
        (
            "files that are in no commit",
            json!({"result": "PASS", "summary": summary(json!({"overlay_paths": ["src/a.rs"]}))}),
            "no-evidence",
            "not run: the suite tested files that are in no commit: src/a.rs",
        ),
    ];
    for (name, result, verdict, reason) in cases {
        let log = format!("some output\n=== suite-result {result}\n");
        let state = json!({"known_reds": {}});
        let run = periodic_run(&state, 1, &rows, None, &[("suite[demo]", log)]);
        let lane = &run["periodic"]["receipts"][0];
        assert_eq!(lane["verdict"], verdict, "{name}: {lane:#}");
        assert!(
            lane["reason"]
                .as_str()
                .is_some_and(|text| text.starts_with(reason)),
            "{name}: {lane:#}"
        );
        assert_eq!(
            run["periodic"]["bead_payloads"].as_array().map(Vec::len),
            Some(usize::from(verdict == "red")),
            "{name}: only a red files a bead: {run:#}"
        );
        assert_eq!(
            run["state"]["periodic"].get("suite[demo]").is_some(),
            verdict != "no-evidence",
            "{name}: a suite that did not run stays due"
        );
        if name == "a scenario failed" {
            assert_eq!(
                lane["failures"],
                json!({"demo::E2E-DEMO-01": ["exit 0 for an empty log"]})
            );
        }
        if name == "an expected red is listed on its own" {
            assert_eq!(lane["expected_red"], json!(["E2E-DEMO-03"]));
            assert_eq!(lane["counts"]["passed"], 5);
        }
    }
}

/// A suite calls RCH itself, so it needs the commit in its environment. Without that it tests
/// the shared working tree.
#[test]
fn a_suite_is_started_through_the_runner_and_on_the_commit_under_test() {
    let result = python(
        r#"
seen = {}

def run(schema_ok, code):
    with tempfile.TemporaryDirectory() as folder:
        root = pathlib.Path(folder)
        summary = {"status": "failed", "failure_class": "test_failure", "commit": "a" * 40, "overlay_paths": [], "tests_passed": 1,
                   "tests_failed": 1, "failed_scenarios": ["E2E-DEMO-01"], "expected_red": [], "not_run": []}
        (root / "summary.json").write_text(json.dumps(summary))
        rows = [{"scenario_id": "E2E-DEMO-00", "observed_outcome": "passed", "error": ""},
                {"scenario_id": "E2E-DEMO-01", "observed_outcome": "failed", "error": "exit 0 for an empty log"}]
        (root / "scenarios.ndjson").write_text("".join(json.dumps(row) + "\n" for row in rows))
        entries = [{"suite": "other"}, {"suite": "demo", "result": "FAIL", "summary_file": str(root / "summary.json"),
                    "summary_schema_ok": schema_ok, "summary_schema_reason": "stale" if not schema_ok else "ok"}]
        (root / "manifest.json").write_text(json.dumps(entries))

        def fake(argv, **options):
            seen.update(argv=argv, env={key: options["env"].get(key) for key in ("E2E_BASE", "E2E_OVERLAY_PATHS", "E2E_TIMEOUT")})
            return subprocess.CompletedProcess(argv, code, f"output\n  Report: x\n  Manifest: {root / 'manifest.json'}\n", "")

        lane = {"id": "suite[demo]", "kind": "suite", "argv": ["scripts/run_all_e2e.sh", "--suite", "demo"], "commit": "a" * 40}
        with patch.object(w.subprocess, "run", fake), patch.dict(os.environ, {"E2E_OVERLAY_PATHS": "src/a.rs", "E2E_TIMEOUT": "9"}):
            text, client_exit = w.suite_run(lane, "a" * 40)
        outcome = w.classify_lane_output(text, client_exit, lane)
        return {key: outcome[key] for key in ("verdict", "reason", "failures")}

print(json.dumps({"red": run(True, 1), "stale": run(False, 1), "seen": seen}))
"#,
    );
    assert_eq!(
        result["seen"],
        json!({
            "argv": ["bash", "scripts/run_all_e2e.sh", "--suite", "demo"],
            "env": {"E2E_BASE": "a".repeat(40), "E2E_OVERLAY_PATHS": null, "E2E_TIMEOUT": null},
        })
    );
    assert_eq!(
        result["red"],
        json!({"verdict": "red", "reason": "suite failure", "failures": {"demo::E2E-DEMO-01": ["exit 0 for an empty log"]}})
    );
    assert_eq!(
        result["stale"],
        json!({"verdict": "no-evidence", "reason": "not run: stale", "failures": {}}),
        "a summary that the runner refused decides nothing"
    );
}

/// `mysql` did not compile for 25 days: no lane builds a feature that no batch touches.
#[test]
fn the_feature_matrix_checks_every_feature_of_the_manifest_or_says_why_not() {
    let planted = std::env::temp_dir().join(format!(
        "main_watchdog_contract_features_{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&planted).expect("temporary folder");
    std::fs::write(
        planted.join("Cargo.toml"),
        "[features]\nnovel = []\nloom-tests = []\nwasm-browser-dev = []\n",
    )
    .expect("planted manifest");
    let result = evaluate(&json!({
        "plan": {"commits": [commit(1, DEV, "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"feature_matrix": [env!("CARGO_MANIFEST_DIR"), planted]},
    }));
    let check = "cargo check -j 4 -p asupersync --lib --message-format=short";
    assert_eq!(
        result["probe_results"]["feature_matrix"][1]["rows"],
        json!([
            [
                "feature-matrix[default+novel]",
                format!("{check} --features novel")
            ],
            [
                "feature-matrix[novel]",
                format!("{check} --no-default-features --features novel")
            ],
            [
                "feature-matrix[wasm32 wasm-browser-dev]",
                format!(
                    "{check} --target wasm32-unknown-unknown --no-default-features --features wasm-browser-dev"
                )
            ],
        ]),
        "a new feature needs no entry anywhere"
    );

    let real = &result["probe_results"]["feature_matrix"][0];
    let strings = |value: &Value| -> Vec<String> {
        serde_json::from_value(value.clone()).expect("a list of names")
    };
    let features = strings(&real["features"]);
    let exceptions = real["exceptions"].as_object().expect("exceptions");
    let rows: Vec<(String, String)> = serde_json::from_value(real["rows"].clone()).expect("rows");
    for feature in &features {
        let checked = rows
            .iter()
            .filter(|(_, command)| command.ends_with(&format!("--features {feature}")))
            .count();
        let expected = match (
            feature.starts_with("wasm-browser-") && feature != "wasm-browser-preview",
            exceptions.contains_key(feature),
        ) {
            (true, true) => 1,
            (false, true) => 0,
            _ => 2,
        };
        assert_eq!(checked, expected, "{feature}");
    }
    for (name, reason) in exceptions {
        assert!(features.contains(name), "`{name}` is no feature any more");
        assert!(
            reason.as_str().is_some_and(|text| text.len() > 10),
            "{name}: {reason}"
        );
    }
}

/// About 1,300 unit tests stood behind features that the list of the weekly library run did not name.
#[test]
fn the_weekly_library_run_turns_on_every_feature_or_says_why_not() {
    let probed = python(
        "import tomllib\n\
         real = list(tomllib.loads(pathlib.Path('Cargo.toml').read_text())['features'])\n\
         def listed(features):\n\
         \x20   row = w.lib_features(features)\n\
         \x20   return [row.id, row.argv[row.argv.index('--features') + 1].split(','), row.argv[-1]]\n\
         # The script asks git for the manifest, and a copy of the sources on a worker has no repository.\n\
         w.manifest_at = lambda sha, folder='': tomllib.loads(pathlib.Path(folder, 'Cargo.toml').read_text())\n\
         planted = ['novel', 'default', 'loom-tests', 'wasm-runtime', 'legacy-internal-test-harnesses', 'another']\n\
         rows = [row.id for row in w.periodic_rows('HEAD', 4)]\n\
         print(json.dumps({'planted': listed(planted), 'real': real, 'on': listed(real)[1],\n\
         \x20   'exceptions': w.LIB_FEATURE_EXCEPTIONS, 'in_calendar': rows.count('lib-features')}))\n",
    );
    assert_eq!(
        probed["planted"],
        json!(["lib-features", ["another", "novel"], "--lib"]),
        "a new feature needs no entry anywhere"
    );
    assert_eq!(probed["in_calendar"], 1);

    let names = |key: &str| -> Vec<String> {
        serde_json::from_value(probed[key].clone()).expect("a list of names")
    };
    let (real, on) = (names("real"), names("on"));
    let exceptions = probed["exceptions"].as_object().expect("exceptions");
    for feature in &real {
        assert_ne!(
            on.contains(feature),
            exceptions.contains_key(feature),
            "{feature}"
        );
    }
    for (name, reason) in exceptions {
        assert!(real.contains(name), "`{name}` is no feature any more");
        assert!(
            reason.as_str().is_some_and(|text| text.len() > 10),
            "{name}: {reason}"
        );
    }
}

/// `hyper-bridge` of the Tokio bridge compiled only together with `tokio-io` (bi2462.307).
#[test]
fn the_matrix_checks_every_feature_of_the_tokio_bridge_alone() {
    let result = evaluate(&json!({
        "plan": {"commits": [commit(1, DEV, "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"bridge_matrix": [["tokio-io", "default", "hyper-bridge"]]},
    }));
    let check = "cargo check -j 4 -p asupersync-tokio-compat --lib --message-format=short";
    assert_eq!(
        result["probe_results"]["bridge_matrix"],
        json!([[
            [
                "feature-matrix[tokio-compat hyper-bridge]",
                format!("{check} --features hyper-bridge")
            ],
            [
                "feature-matrix[tokio-compat tokio-io]",
                format!("{check} --features tokio-io")
            ],
        ]])
    );
}

/// `summary` always ended with 0 and named no lane, so a watchdog that had stopped looked well.
#[test]
fn summary_refuses_a_lane_that_is_too_old_or_had_a_gap() {
    let result = python(
        r#"
import contextlib, io
now = dt.datetime(2026, 9, 24, 12, tzinfo=dt.timezone.utc)
limits = {"check-default": dt.timedelta(days=1), "feature-matrix[kafka]": dt.timedelta(days=8)}

def receipt(lane, days_ago, verdict="green"):
    return {"lane": lane, "sha": "a" * 40, "recorded_at": (now - dt.timedelta(days=days_ago)).isoformat(), "verdict": verdict, "not_run": []}

def summary(receipts, *options):
    def ages(path, since, until, issues, at, start):
        return {"lane_ages": w.lane_ages(receipts, limits, now, start)}
    out, err = io.StringIO(), io.StringIO()
    with patch.object(w, "summary", ages), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = w.main(["summary", "--since", "x", *options])
    return {"code": code, "named": err.getvalue().splitlines(), "ages": json.loads(out.getvalue())["lane_ages"]}

week = ["--limits", "--limits-from", "2026-09-17T12:00:00+00:00"]
matrix = [receipt("feature-matrix[kafka]", 6)]
daily = [receipt("check-default", days) for days in range(1, 9)]
print(json.dumps({
    "stopped eight days ago": summary([receipt("check-default", 8), receipt("feature-matrix[kafka]", 9)], "--limits"),
    "the same without the option": summary([receipt("check-default", 8)]),
    "three empty days": summary([r for r in daily if r["recorded_at"][:10] not in ("2026-09-21", "2026-09-22", "2026-09-23")]
                                + [receipt("check-default", 0)] + matrix, *week),
    "three empty days, no start": summary([receipt("check-default", 0), receipt("check-default", 4)] + matrix, "--limits"),
    "no gap": summary(daily + [receipt("check-default", 0), receipt("targeted-lib", 90)] + matrix, *week),
    "only refused today": summary([receipt("check-default", 0, "deferred"), receipt("check-default", 3)] + matrix, "--limits"),
    "partial counts": summary([receipt("check-default", 0, "partial")] + matrix, "--limits"),
}))
"#,
    );
    let outcome = |case: &str| {
        let ages = &result[case]["ages"];
        (
            result[case]["code"].as_i64().expect("exit code"),
            ages["too_old"].clone(),
            ages["gaps"].as_array().expect("gaps").len(),
        )
    };
    let named = |case: &str| result[case]["named"].to_string();
    let both = json!(["check-default", "feature-matrix[kafka]"]);
    assert_eq!(outcome("stopped eight days ago"), (1, both, 0));
    assert!(
        named("stopped eight days ago").contains("check-default: newest receipt 2026-09-16"),
        "{result:#}"
    );
    assert_eq!(outcome("the same without the option").0, 0);
    assert_eq!(outcome("three empty days"), (1, json!([]), 1), "{result:#}");
    assert!(
        named("three empty days").contains("check-default: no receipt for 96.0 h, from 2026-09-20"),
        "{result:#}"
    );
    assert_eq!(outcome("three empty days, no start").0, 0);
    assert_eq!(
        outcome("no gap"),
        (0, json!([]), 0),
        "a lane that only some batches need has no limit: {result:#}"
    );
    assert_eq!(
        outcome("only refused today"),
        (1, json!(["check-default"]), 0)
    );
    assert_eq!(outcome("partial counts").0, 0, "{result:#}");

    // The limits belong to the lanes that every batch runs, and to the periodic ones.
    let limits = evaluate(&json!({
        "plan": {"commits": [commit(1, DEV, "x")], "lanes": []}, "lane_logs": {}, "probes": {"lane_limits": true},
    }))["probe_results"]["lane_limits"]
        .clone();
    for (lane, hours) in [
        ("check-default", 24.0),
        ("clippy-default", 24.0),
        ("lib-all", 24.0),
        ("native-cancel-contract", 24.0),
        ("suite[gate-controls]", 48.0),
    ] {
        assert_eq!(limits[lane], hours, "{limits:#}");
    }
    assert!(limits.get("targeted-lib").is_none(), "{limits:#}");
}

#[test]
fn each_lane_leaves_one_line_with_its_times_and_counts() {
    let log = lib_log(&[("net::x::tests::works", true)], 4).replace("in 1000ms", "in 61000ms");
    let tests = "  INFO rch::hook: Selected worker: hz3 at ubuntu@host\n".to_owned() + &log;
    let run = run_at(
        9,
        &json!({"known_reds": {}}),
        &[
            (
                check_lane(),
                "[main-watchdog] lane took 95 s\n".to_owned() + &build_green(),
            ),
            (
                test_lane("lib-all", &["cargo", "test", "--lib"], &["lib"]),
                "[main-watchdog] lane took 600 s\n".to_owned() + &tests,
            ),
        ],
    );
    let lines: Vec<Value> = run["lane_lines"]
        .as_array()
        .expect("lines")
        .iter()
        .map(|line| {
            let line = line.as_str().expect("text");
            assert!(!line.contains('\n'), "{line}");
            serde_json::from_str(line).expect("one JSON document per line")
        })
        .collect();
    assert_eq!(
        lines,
        [
            json!({"sha": sha(9), "lane": "check-default", "worker": "hz3", "queued_s": 35, "ran_s": 60,
                   "selected": null, "passed": null, "failed": null, "ignored": null, "verdict": "green"}),
            json!({"sha": sha(9), "lane": "lib-all", "worker": "hz3", "queued_s": 539, "ran_s": 61,
                   "selected": 1, "passed": 1, "failed": 0, "ignored": 0, "verdict": "green"}),
        ]
    );
}

/// RCH ends a lane at its time limit with exit 137, which was read as a red of the code. Only a
/// test that was still running then, or one that had failed, says something about the commit.
#[test]
fn a_lane_that_was_ended_at_its_time_limit_is_red_only_for_a_test_that_hung() {
    let limit = "[RCH] remote hz3 exceeded its configured deadline (exit 137); not retrying\n";
    let end = "  Remote command finished: exit=137 in 7200000ms\n".to_owned() + limit;
    let unit = test_lane("lib-all", &["cargo", "test", "--lib"], &["lib"]);
    let started = target_header("lib") + "running 2 tests\ntest net::a::tests::works ... ok\n";
    let slow = "test net::b::tests::waits has been running for over 60 seconds\n";
    let ended = "test net::b::tests::waits ... ok\n";
    for (name, lane, log, verdict, failing) in [
        (
            "a check",
            check_lane(),
            "    Checking asupersync v0.7.0\n".to_owned() + &end,
            "no-evidence",
            json!([]),
        ),
        (
            "no test had hung",
            unit.clone(),
            started.clone() + &end,
            "no-evidence",
            json!([]),
        ),
        (
            "a slow test had ended",
            unit.clone(),
            started.clone() + slow + ended + &end,
            "no-evidence",
            json!([]),
        ),
        (
            "a test was still running",
            unit,
            started + slow + &end,
            "red",
            json!(["lib::net::b::tests::waits"]),
        ),
    ] {
        let id = lane["id"].as_str().expect("lane id").to_owned();
        let run = run_at(9, &json!({"known_reds": {}}), &[(lane, log)]);
        let lane = receipt(&run, &id);
        assert_eq!(lane["verdict"], verdict, "{name}: {lane:#}");
        assert_eq!(lane["failing_targets"], failing, "{name}: {lane:#}");
    }
}

/// Without this, nobody runs the targets of a commit again whose bead a green run left open.
#[test]
fn the_next_plan_includes_what_a_green_run_did_not_show() {
    let result = python(
        r#"
def record(sha, scan_unsafe=True):
    return {"sha": sha, "author_email": "dev@example.com", "message": "", "beads": [], "is_merge": False, "unsafe_paths": [],
            "paths": {"new": ["src/new.rs"], "old": ["tests/old_native.rs"]}[sha]}

def git(*args, check=True):
    if args[0] == "rev-list":
        return "new\n"
    assert args[:2] == ("cat-file", "-t"), args
    return "commit\n" if args[2] == "old" else ""

planned = []
with patch.object(w, "git", git), patch.object(w, "commit_record", record), patch.object(w, "phase6_report", lambda c: []), \
     patch.object(w, "build_lanes", lambda head, paths, jobs, everything: planned.append([head, paths]) or ([], [])):
    state = {"last_covered": "base", "receipt_gaps": {"old": ["test target old_native"], "rewritten": ["check-default"]}}
    plan = w.make_plan(None, "main", 25, 2, False, state)
print(json.dumps({"planned": planned, "commits": [c["sha"] for c in plan["commits"]], "owed": plan["owed_commits"]}))
"#,
    );
    assert_eq!(
        result,
        json!({
            "planned": [["new", ["src/new.rs", "tests/old_native.rs"]]],
            "commits": ["new"],
            "owed": ["old"],
        })
    );
}

#[test]
fn first_run_ledger_names_targets_no_lane_has_executed() {
    // A target that ran zero tests is not executed; one that ran tests is.
    let lane = json!({
        "id": "targeted-tests[default]", "kind": "test", "argv": ["cargo", "test"],
        "expected_targets": ["alpha_native", "beta_native"],
    });
    let log = format!(
        "{}     Running tests/beta_native.rs (x)\nrunning 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n",
        test_green("alpha_native", 2).replace("  Remote command finished: exit=0 in 1000ms\n", "")
    ) + "  Remote command finished: exit=0 in 1000ms\n";
    let scenario = json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": [lane]},
        "lane_logs": {"targeted-tests[default]": {sha(1): {"log": log}}},
        "probes": {"first_run_ledger": [
            {"added": ["alpha_native", "beta_native"], "receipts": [{"targets_executed": ["alpha_native"]}]},
            {"added": ["alpha_native"], "receipts": [{"targets_executed": ["alpha_native"]}]},
        ]},
    });
    let result = evaluate(&scenario);
    assert_eq!(
        receipt(&result, "targeted-tests[default]")["targets_executed"],
        json!(["alpha_native"])
    );
    assert_eq!(
        result["probe_results"]["first_run_ledger"],
        json!([
            {"added": 2, "never_run": ["beta_native"]},
            {"added": 1, "never_run": []}
        ])
    );
}

#[test]
fn stranded_work_and_duplicate_fixes_alert_only_past_their_thresholds() {
    let now = "2026-09-24T12:00:00+00:00";
    let scenario = json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {
            "stranded": [
                {"now": now, "tree": {"ahead": 2, "oldest_unpushed_at": "2026-09-24T09:00:00+00:00",
                                      "oldest_unpushed_beads": ["asupersync-x1"], "behind": 0}},
                {"now": now, "tree": {"ahead": 2, "oldest_unpushed_at": "2026-09-24T11:00:00+00:00",
                                      "oldest_unpushed_beads": [], "behind": 5}},
                {"now": now, "tree": {"ahead": 0, "landed_elsewhere": 4, "behind": 6}},
            ],
            "duplicate_fixes": [
                {"origin": [{"id": "o1", "beads": ["asupersync-fix1", "asupersync-bi2462.162"],
                             "hunks": {"src/a.rs": [[10, 20]]}}],
                 "local": [
                     {"id": "same-bead", "beads": ["asupersync-fix1"], "hunks": {}},
                     {"id": "process-bead-disjoint", "beads": ["asupersync-bi2462.162"],
                      "hunks": {"src/a.rs": [[30, 40]]}},
                     {"id": "overlap", "beads": [], "hunks": {"src/a.rs": [[18, 25]]}},
                 ]},
            ],
            "diff_hunks": [
                "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -10,3 +10,4 @@ fn x\n-a\n@@ -40 +41,2 @@\n+b\n@@ -50,0 +52 @@\n+c\n",
            ],
        },
    });
    let probes = &evaluate(&scenario)["probe_results"];
    let stranded = probes["stranded_alerts"].as_array().expect("stranded");
    let first = stranded[0].as_array().expect("case 0");
    assert_eq!(first.len(), 1, "{stranded:?}");
    assert!(
        first[0]
            .as_str()
            .expect("alert")
            .starts_with("stranded: main is 2 commit(s) ahead")
            && first[0].as_str().expect("alert").contains("asupersync-x1"),
        "{first:?}"
    );
    assert_eq!(
        stranded[1],
        json!([]),
        "1 h unpushed and 5 behind stay silent"
    );
    let third: Vec<&str> = stranded[2]
        .as_array()
        .expect("case 2")
        .iter()
        .map(|a| a.as_str().expect("alert"))
        .collect();
    assert!(
        third.len() == 2
            && third[0].starts_with("stale: 4 commit(s)")
            && third[1].starts_with("behind: main is 6"),
        "{third:?}"
    );
    assert_eq!(
        probes["duplicate_fixes"],
        json!([[
            {"origin": "o1", "local": "same-bead", "beads": ["asupersync-fix1"], "overlapping_files": []},
            {"origin": "o1", "local": "overlap", "beads": [], "overlapping_files": ["src/a.rs"]}
        ]]),
        "a shared process bead and disjoint lines are not a duplicate"
    );
    assert_eq!(
        probes["diff_hunks"],
        json!([{"src/a.rs": [[10, 12], [40, 40], [50, 50]]}])
    );
}

/// A failing lib unit test is keyed `lib::<test>`. The lib target exists wherever
/// src/lib.rs does; looking for tests/lib.rs made every bisect probe read
/// target-absent, so run2 blamed its batch head (bi2462.147.4).
#[test]
fn lib_unit_test_target_exists_through_src_lib() {
    let scenario = json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"target_root_paths": [
            {"name": "lib"},
            {"name": "alpha_native"},
            {"name": "beta", "registry": {"tests/b/main.rs": {"name": "beta", "features": []}}},
        ]},
    });
    assert_eq!(
        evaluate(&scenario)["probe_results"]["target_root_paths"],
        json!([
            ["src/lib.rs"],
            ["tests/alpha_native.rs"],
            ["tests/b/main.rs"]
        ])
    );
}

/// bi2462.147.1 item 5: an owner decision recorded in a bead comment with no later commit
/// citing the bead is listed after 48 h. A passing mention of the phrase is not a decision.
#[test]
fn decision_ledger_lists_owner_decisions_nothing_has_implemented() {
    let decision =
        |at: &str| json!({"created_at": at, "text": "OWNER DECISION, recorded verbatim: ship it."});
    let scenario = json!({
        "plan": {"commits": [commit(1, "dev@example.com", "x")], "lanes": []},
        "lane_logs": {},
        "probes": {"decision_ledger": [{
            "now": "2026-09-24T12:00:00+00:00",
            "issues": [
                {"id": "asupersync-done", "status": "open", "comments": [decision("2026-09-20T00:00:00Z")]},
                {"id": "asupersync-stale", "status": "open", "comments": [decision("2026-09-21T00:00:00Z")]},
                {"id": "asupersync-young", "status": "open", "comments": [decision("2026-09-24T00:00:00Z")]},
                {"id": "asupersync-settled", "status": "closed", "comments": [decision("2026-09-20T00:00:00Z")]},
                {"id": "asupersync-mention", "status": "open", "comments": [
                    {"created_at": "2026-09-20T00:00:00Z", "text": "this remains the owner decision to make"}
                ]},
            ],
            "commits": [
                // Before the decision: does not count as implementing it.
                {"sha": sha(1), "committed_at": "2026-09-19T00:00:00+00:00", "beads": ["asupersync-stale"]},
                {"sha": sha(2), "committed_at": "2026-09-21T00:00:00+00:00", "beads": ["asupersync-done"]},
            ],
        }]},
    });
    let rows = evaluate(&scenario)["probe_results"]["decision_ledger"][0].clone();
    let statuses: Vec<(String, String)> = rows
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| {
            (
                r["bead"].as_str().expect("bead").to_owned(),
                r["status"].as_str().expect("status").to_owned(),
            )
        })
        .collect();
    let expected: Vec<(String, String)> = [
        ("asupersync-done", "implemented"),
        ("asupersync-settled", "closed"),
        ("asupersync-stale", "stale"),
        ("asupersync-young", "pending"),
    ]
    .into_iter()
    .map(|(b, s)| (b.to_owned(), s.to_owned()))
    .collect();
    assert_eq!(statuses, expected, "{rows:#}");
    assert_eq!(rows[0]["implemented_by"], sha(2));
}

/// A row of the calendar runs a week after the change that broke it. A suite that was renamed, or a
/// new one in another workspace member, shows here at once (bi2462.302).
#[test]
fn the_calendar_names_the_suites_that_exist() {
    let probed = python(
        "import tomllib\n\
         root = tomllib.loads(pathlib.Path('Cargo.toml').read_text())\n\
         members = [m for m in root['workspace']['members'] if m != '.']\n\
         browser = '#![cfg(target_arch = \"wasm32\")]'\n\
         suites = sorted(f.stem for m in members for f in pathlib.Path(m, 'tests').glob('*.rs') \
         if browser not in f.read_text())\n\
         named = {t['name'] for t in root['test']} | {f.stem for f in pathlib.Path('tests').glob('*.rs')}\n\
         asked = {b for row in w.PERIODIC_LANES if '--manifest-path' not in row.argv \
         for a, b in zip(row.argv, row.argv[1:]) if a == '--test'}\n\
         print(json.dumps([suites, sorted(asked - named), len(asked) > 20]))\n",
    );
    let member_suites = python("print(json.dumps(list(w.MEMBER_SUITES)))\n");
    assert_eq!(probed, json!([member_suites, [], true]));
}

#[test]
fn script_documents_its_non_claims() {
    let source = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/main_watchdog.py"),
    )
    .expect("read watchdog");
    for marker in [
        "asupersync-bi2462.147",
        "It never\nreverts, edits, or pushes anyone's code.",
        "--clean-overlay",
        "never green",
    ] {
        assert!(
            source.contains(marker),
            "watchdog docstring lost: {marker:?}"
        );
    }
}
