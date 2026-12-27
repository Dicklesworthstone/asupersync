//! Capability token model contract invariants (AA-07.1).

#![allow(missing_docs)]

use asupersync::cx::macaroon::AttenuationError;
use asupersync::cx::{
    CaveatPredicate, MacaroonToken, RevocationLimits, RevocationSet, VerificationContext,
};
use asupersync::security::key::AuthKey;
use serde_json::Value;
use std::collections::HashSet;

const DOC_PATH: &str = "docs/capability_token_model_contract.md";
const ARTIFACT_PATH: &str = "artifacts/capability_token_model_v1.json";
const RUNNER_PATH: &str = "scripts/run_capability_token_model_smoke.sh";

fn load_artifact() -> Value {
    let content =
        std::fs::read_to_string(ARTIFACT_PATH).expect("artifact must exist at expected path");
    serde_json::from_str(&content).expect("artifact must be valid JSON")
}

fn load_doc() -> String {
    std::fs::read_to_string(DOC_PATH).expect("contract doc must exist")
}

fn load_runner() -> String {
    std::fs::read_to_string(RUNNER_PATH).expect("runner script must exist")
}

// ── Document stability ─────────────────────────────────────────────

#[test]
fn doc_exists_and_has_required_sections() {
    let doc = load_doc();
    for section in &[
        "## Purpose",
        "## Contract Artifacts",
        "## Token Structure",
        "## Capability Hierarchy",
        "## Attenuation Rules",
        "## Revocation",
        "## Threat Model",
        "## Validation",
        "## Cross-References",
    ] {
        assert!(doc.contains(section), "doc must contain section: {section}");
    }
}

#[test]
fn doc_references_bead_id() {
    let doc = load_doc();
    let art = load_artifact();
    let bead_id = art["bead_id"].as_str().unwrap();
    assert!(
        doc.contains(bead_id),
        "doc must reference bead_id {bead_id}"
    );
}

#[test]
fn doc_validation_command_is_rch_scoped() {
    let doc = load_doc();
    for token in [
        "rch exec --",
        "CARGO_TARGET_DIR=${TMPDIR:-/tmp}/",
        "cargo test -p asupersync --test capability_token_model_contract --features test-internals",
    ] {
        assert!(
            doc.contains(token),
            "doc validation command must contain: {token}"
        );
    }
}

// ── Artifact stability ─────────────────────────────────────────────

#[test]
fn artifact_has_contract_version() {
    let art = load_artifact();
    assert_eq!(
        art["contract_version"].as_str().unwrap(),
        "capability-token-model-v1"
    );
}

#[test]
fn artifact_has_runner_script() {
    let art = load_artifact();
    let runner = art["runner_script"].as_str().unwrap();
    assert!(
        std::path::Path::new(runner).exists(),
        "runner script must exist at {runner}"
    );
}

// ── Token structure ────────────────────────────────────────────────

#[test]
fn token_has_required_fields() {
    let art = load_artifact();
    let fields = art["token_structure"]["required_fields"]
        .as_array()
        .unwrap();
    let strs: Vec<&str> = fields.iter().map(|f| f.as_str().unwrap()).collect();
    for required in &[
        "token_id",
        "issuer_id",
        "subject_id",
        "capabilities",
        "caveats",
        "expiry_epoch",
        "attenuation_depth",
        "parent_token_id",
        "nonce",
    ] {
        assert!(
            strs.contains(required),
            "token must have field '{required}'"
        );
    }
}

#[test]
fn token_capability_types_are_nonempty() {
    let art = load_artifact();
    let types = art["token_structure"]["capability_types"]
        .as_array()
        .unwrap();
    assert!(types.len() >= 3, "must have at least 3 capability types");
}

#[test]
fn token_capability_type_ids_are_unique() {
    let art = load_artifact();
    let types = art["token_structure"]["capability_types"]
        .as_array()
        .unwrap();
    let ids: Vec<&str> = types
        .iter()
        .map(|t| t["type_id"].as_str().unwrap())
        .collect();
    let mut deduped = ids.clone();
    deduped.sort_unstable();
    deduped.dedup();
    assert_eq!(
        ids.len(),
        deduped.len(),
        "capability type_ids must be unique"
    );
}

#[test]
fn token_capability_types_have_cap_prefix() {
    let art = load_artifact();
    let types = art["token_structure"]["capability_types"]
        .as_array()
        .unwrap();
    for cap in types {
        let tid = cap["type_id"].as_str().unwrap();
        assert!(
            tid.starts_with("CAP-"),
            "capability type '{tid}' must start with CAP-"
        );
    }
}

#[test]
fn token_includes_observe_and_admin() {
    let art = load_artifact();
    let types = art["token_structure"]["capability_types"]
        .as_array()
        .unwrap();
    let ids: Vec<&str> = types
        .iter()
        .map(|t| t["type_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"CAP-OBSERVE"), "must have CAP-OBSERVE");
    assert!(ids.contains(&"CAP-ADMIN"), "must have CAP-ADMIN");
}

#[test]
fn token_max_attenuation_depth_is_positive() {
    let art = load_artifact();
    let depth = art["token_structure"]["max_attenuation_depth"]
        .as_u64()
        .unwrap();
    assert!(depth > 0, "max attenuation depth must be positive");
}

// ── Attenuation model ──────────────────────────────────────────────

#[test]
fn attenuation_rules_are_nonempty() {
    let art = load_artifact();
    let rules = art["attenuation_model"]["rules"].as_array().unwrap();
    assert!(rules.len() >= 3, "must have at least 3 attenuation rules");
}

#[test]
fn attenuation_rule_ids_are_unique() {
    let art = load_artifact();
    let rules = art["attenuation_model"]["rules"].as_array().unwrap();
    let ids: Vec<&str> = rules
        .iter()
        .map(|r| r["rule_id"].as_str().unwrap())
        .collect();
    let mut deduped = ids.clone();
    deduped.sort_unstable();
    deduped.dedup();
    assert_eq!(ids.len(), deduped.len(), "rule_ids must be unique");
}

#[test]
fn attenuation_includes_monotonic_and_no_amplification() {
    let art = load_artifact();
    let rules = art["attenuation_model"]["rules"].as_array().unwrap();
    let ids: Vec<&str> = rules
        .iter()
        .map(|r| r["rule_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"ATT-MONOTONIC"), "must have ATT-MONOTONIC");
    assert!(
        ids.contains(&"ATT-NO-AMPLIFICATION"),
        "must have ATT-NO-AMPLIFICATION"
    );
}

// ── Caveat types ───────────────────────────────────────────────────

#[test]
fn caveat_types_are_nonempty() {
    let art = load_artifact();
    let caveats = art["caveat_types"].as_array().unwrap();
    assert!(!caveats.is_empty(), "must have at least one caveat type");
}

#[test]
fn caveat_ids_are_unique() {
    let art = load_artifact();
    let caveats = art["caveat_types"].as_array().unwrap();
    let ids: Vec<&str> = caveats
        .iter()
        .map(|c| c["caveat_id"].as_str().unwrap())
        .collect();
    let mut deduped = ids.clone();
    deduped.sort_unstable();
    deduped.dedup();
    assert_eq!(ids.len(), deduped.len(), "caveat_ids must be unique");
}

// ── Revocation model ───────────────────────────────────────────────

#[test]
fn revocation_mechanisms_are_nonempty() {
    let art = load_artifact();
    let mechs = art["revocation_model"]["mechanisms"].as_array().unwrap();
    assert!(
        mechs.len() >= 2,
        "must have at least 2 revocation mechanisms"
    );
}

#[test]
fn revocation_includes_cascade() {
    let art = load_artifact();
    let mechs = art["revocation_model"]["mechanisms"].as_array().unwrap();
    assert!(
        mechs
            .iter()
            .any(|m| m["mechanism_id"].as_str().unwrap() == "REV-CASCADE"),
        "must have cascade revocation"
    );
}

#[test]
fn revocation_log_is_required() {
    let art = load_artifact();
    assert!(
        art["revocation_model"]["revocation_log_required"]
            .as_bool()
            .unwrap(),
        "revocation log must be required"
    );
}

// ── Threat model ───────────────────────────────────────────────────

#[test]
fn threat_scenarios_are_nonempty() {
    let art = load_artifact();
    let scenarios = art["threat_model"]["scenarios"].as_array().unwrap();
    assert!(
        scenarios.len() >= 3,
        "must have at least 3 threat scenarios"
    );
}

#[test]
fn threat_scenarios_have_mitigations() {
    let art = load_artifact();
    let scenarios = art["threat_model"]["scenarios"].as_array().unwrap();
    for scenario in scenarios {
        let sid = scenario["scenario_id"].as_str().unwrap();
        let mitigation = scenario["mitigation"].as_str().unwrap();
        assert!(
            !mitigation.is_empty(),
            "{sid}: must have non-empty mitigation"
        );
    }
}

// ── Structured logging ─────────────────────────────────────────────

#[test]
fn structured_log_fields_are_nonempty_and_unique() {
    let art = load_artifact();
    let fields = art["structured_log_fields_required"].as_array().unwrap();
    assert!(!fields.is_empty(), "log fields must be nonempty");
    let strs: Vec<&str> = fields.iter().map(|f| f.as_str().unwrap()).collect();
    let mut deduped = strs.clone();
    deduped.sort_unstable();
    deduped.dedup();
    assert_eq!(strs.len(), deduped.len(), "log fields must be unique");
}

// ── Smoke / runner ─────────────────────────────────────────────────

#[test]
fn smoke_scenarios_are_rch_routed() {
    let art = load_artifact();
    let scenarios = art["smoke_scenarios"].as_array().unwrap();
    assert!(scenarios.len() >= 3, "must have at least 3 smoke scenarios");
    for scenario in scenarios {
        let sid = scenario["scenario_id"].as_str().unwrap();
        let cmd = scenario["command"].as_str().unwrap();
        assert!(cmd.contains("RCH_BIN"), "{sid}: must use configurable rch");
        assert!(cmd.contains("exec --"), "{sid}: must use rch exec");
        assert!(
            cmd.contains("CARGO_TARGET_DIR=${TMPDIR:-/tmp}/"),
            "{sid}: must use TMPDIR-aware target dir"
        );
        assert!(
            cmd.contains("cargo test -p asupersync"),
            "{sid}: must scope cargo test to asupersync"
        );
        assert!(
            scenario["test_filter"]
                .as_str()
                .is_some_and(|filter| !filter.is_empty()),
            "{sid}: must pin a test filter"
        );
    }
}

#[test]
fn runner_script_exists_and_declares_modes() {
    let runner = load_runner();
    for token in [
        "--list",
        "--dry-run",
        "--execute",
        "--scenario",
        "RCH_BIN",
        "timeout",
        "RCH_LOCAL_FALLBACK_PATTERN=",
        r#"grep -Eiq "$RCH_LOCAL_FALLBACK_PATTERN""#,
        "[RCH\\] local",
        "falling back to local",
        "local fallback",
        "fallback to local",
        "executing locally",
        "validation_passed",
        "capability-token-model-smoke-bundle-v1",
        "capability-token-model-smoke-run-report-v1",
    ] {
        assert!(runner.contains(token), "runner missing token: {token}");
    }
    assert!(
        !runner.contains("eval "),
        "runner must avoid string-based eval execution"
    );
}

// ── Functional: attenuation hierarchy ───────────────────────────────

#[test]
fn attenuation_hierarchy_is_acyclic() {
    let art = load_artifact();
    let types = art["token_structure"]["capability_types"]
        .as_array()
        .unwrap();

    // Build adjacency: type_id -> attenuable_to
    let mut reachable: HashSet<(&str, &str)> = HashSet::new();
    for cap in types {
        let from = cap["type_id"].as_str().unwrap();
        if let Some(targets) = cap["attenuable_to"].as_array() {
            for target in targets {
                reachable.insert((from, target.as_str().unwrap()));
            }
        }
    }

    // Check no capability is reachable from itself via transitive closure
    let ids: Vec<&str> = types
        .iter()
        .map(|t| t["type_id"].as_str().unwrap())
        .collect();
    for &id in &ids {
        // Simple reachability check via BFS
        let mut visited = HashSet::new();
        let mut queue: Vec<&str> = reachable
            .iter()
            .filter(|(from, _)| *from == id)
            .map(|(_, to)| *to)
            .collect();
        while let Some(node) = queue.pop() {
            assert!(node != id, "cycle detected: {id} is reachable from itself");
            if visited.insert(node) {
                for (from, to) in &reachable {
                    if *from == node {
                        queue.push(to);
                    }
                }
            }
        }
    }
}

#[test]
fn attenuation_admin_can_reach_observe() {
    let art = load_artifact();
    let types = art["token_structure"]["capability_types"]
        .as_array()
        .unwrap();

    // BFS from CAP-ADMIN to check CAP-OBSERVE is reachable
    let mut visited = HashSet::new();
    let mut queue = vec!["CAP-ADMIN"];
    while let Some(node) = queue.pop() {
        if visited.insert(node) {
            let cap = types
                .iter()
                .find(|t| t["type_id"].as_str().unwrap() == node);
            if let Some(cap) = cap {
                if let Some(targets) = cap["attenuable_to"].as_array() {
                    for target in targets {
                        queue.push(target.as_str().unwrap());
                    }
                }
            }
        }
    }

    assert!(
        visited.contains("CAP-OBSERVE"),
        "CAP-ADMIN must be able to attenuate to CAP-OBSERVE"
    );
}

// ── Functional: the rules with real tokens ──────────────────────────

const IDENTIFIER: &str = "controller:seam";

fn issuer_key() -> AuthKey {
    AuthKey::from_seed(71)
}

fn grant() -> MacaroonToken {
    MacaroonToken::mint(&issuer_key(), IDENTIFIER, "token-model")
}

fn narrowed(token: &MacaroonToken, caveat: CaveatPredicate) -> MacaroonToken {
    token.clone().try_add_caveat(caveat).unwrap()
}

/// The error is the rule that refused the token.
fn verify(
    token: &MacaroonToken,
    context: &VerificationContext,
    revocations: &RevocationSet,
) -> Result<(), &'static str> {
    token
        .verify_unrevoked_for_identifier(&issuer_key(), IDENTIFIER, context, &[], revocations)
        .map_err(|error| error.rule())
}

fn no_revocations() -> RevocationSet {
    RevocationSet::issuer(RevocationLimits::default())
}

#[test]
fn attenuation_child_subset_enforced() {
    let set = no_revocations();
    let parent = narrowed(&grant(), CaveatPredicate::ResourceScope("jobs/*".into()));
    let child = narrowed(&parent, CaveatPredicate::ResourceScope("jobs/7".into()));
    let wider = narrowed(&child, CaveatPredicate::ResourceScope("**".into()));
    let at = |token, path| {
        let context = VerificationContext::new().with_resource(path);
        verify(token, &context, &set)
    };
    assert_eq!(at(&parent, "jobs/7"), Ok(()));
    assert_eq!(at(&parent, "jobs/8"), Ok(()));
    assert_eq!(at(&parent, "keys/7"), Err("caveat"));
    for token in [&child, &wider] {
        assert_eq!(at(token, "jobs/7"), Ok(()));
        for path in ["jobs/8", "keys/7"] {
            assert_eq!(
                at(token, path),
                Err("caveat"),
                "a child must be a subset of its parent"
            );
        }
    }
}

#[test]
fn attenuation_expiry_enforced() {
    let set = no_revocations();
    let parent = narrowed(&grant(), CaveatPredicate::TimeBefore(100));
    let sooner = narrowed(&parent, CaveatPredicate::TimeBefore(50));
    let later = narrowed(&parent, CaveatPredicate::TimeBefore(150));
    for (token, expiry) in [(&parent, 100), (&sooner, 50), (&later, 100)] {
        assert_eq!(token.expires_before_ms(), Some(expiry));
        let at = |time| verify(token, &VerificationContext::new().with_time(time), &set);
        assert_eq!(at(expiry - 1), Ok(()));
        assert_eq!(
            at(expiry),
            Err("caveat"),
            "a child must not outlive its parent"
        );
    }
}

#[test]
fn attenuation_depth_enforced() {
    let max = load_artifact()["token_structure"]["max_attenuation_depth"]
        .as_u64()
        .unwrap();
    let max = usize::try_from(max).unwrap();
    let mut token = grant();
    for depth in 1..=max {
        token = narrowed(&token, CaveatPredicate::RegionScope(1));
        assert_eq!(token.caveat_count(), depth);
    }
    let context = VerificationContext::new().with_region(1);
    assert_eq!(verify(&token, &context, &no_revocations()), Ok(()));
    assert_eq!(
        token
            .try_add_caveat(CaveatPredicate::RegionScope(1))
            .unwrap_err(),
        AttenuationError::TooManyCaveats {
            actual: max + 1,
            max
        },
        "the document and the code must state the same depth"
    );
    assert!(load_doc().contains(&format!("at most {max} caveats")));
}

// ── Functional: revocation cascade ──────────────────────────────────

/// root -> child 1 -> grandchild, root -> child 2
fn family() -> [MacaroonToken; 4] {
    let root = grant();
    let child1 = root.clone().try_add_delegation_id([1; 16]).unwrap();
    let child2 = root.clone().try_add_delegation_id([2; 16]).unwrap();
    let grandchild = narrowed(&child1, CaveatPredicate::RegionScope(1));
    [root, child1, grandchild, child2]
}

#[test]
fn revocation_cascade_revokes_descendants() {
    let (family, set) = (family(), no_revocations());
    let context = VerificationContext::new().with_region(1);
    for token in &family {
        assert_eq!(verify(token, &context, &set), Ok(()));
    }
    set.revoke(&issuer_key(), &family[0]).unwrap();
    for token in &family {
        assert_eq!(
            verify(token, &context, &set),
            Err("revoked"),
            "root + 3 descendants must be revoked"
        );
    }
}

#[test]
fn revocation_does_not_affect_siblings_parent() {
    let ([root, child1, grandchild, child2], set) = (family(), no_revocations());
    let context = VerificationContext::new().with_region(1);
    set.revoke(&issuer_key(), &child1).unwrap();
    assert_eq!(verify(&child1, &context, &set), Err("revoked"));
    assert_eq!(
        verify(&grandchild, &context, &set),
        Err("revoked"),
        "grandchild must be cascaded"
    );
    assert_eq!(
        verify(&root, &context, &set),
        Ok(()),
        "parent must not be revoked"
    );
    assert_eq!(
        verify(&child2, &context, &set),
        Ok(()),
        "sibling must not be revoked"
    );
}
