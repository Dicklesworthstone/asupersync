//! Authority flow audit contract invariants (AA-07.3).

#![allow(missing_docs)]

use asupersync::cx::macaroon::AttenuationError;
use asupersync::cx::{
    CaveatPredicate, Cx, MacaroonToken, RevocationClocks, RevocationLimits, RevocationSet,
    VerificationContext,
};
use asupersync::runtime::{RuntimeBuilder, SpawnError};
use asupersync::security::key::AuthKey;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::time::Duration;

const DOC_PATH: &str = "docs/authority_flow_audit_contract.md";
const ARTIFACT_PATH: &str = "artifacts/authority_flow_audit_v1.json";
const RUNNER_PATH: &str = "scripts/run_authority_flow_audit_smoke.sh";
const DRIFT_GOLDEN_PATH: &str =
    "tests/fixtures/authority_flow_audit/drift_detection_projection.json";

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

fn load_drift_golden() -> Value {
    let content = load_drift_golden_text();
    serde_json::from_str(&content).expect("drift golden must be valid JSON")
}

fn load_drift_golden_text() -> String {
    std::fs::read_to_string(DRIFT_GOLDEN_PATH).expect("drift detection golden fixture must exist")
}

fn drift_detection_projection() -> Value {
    let art = load_artifact();
    let drift = &art["drift_detection"];
    json!({
        "contract_version": art["contract_version"],
        "drift_detection": {
            "source_paths": drift["source_paths"],
            "required_rule_prefixes": drift["required_rule_prefixes"],
            "check_ids": drift["checks"]
                .as_array()
                .expect("drift checks must be array")
                .iter()
                .map(|check| check["check_id"].clone())
                .collect::<Vec<_>>(),
            "failure_modes": drift["checks"]
                .as_array()
                .expect("drift checks must be array")
                .iter()
                .map(|check| check["failure_mode"].clone())
                .collect::<Vec<_>>(),
            "safety": drift["safety"],
        },
        "structured_log_fields_required": art["structured_log_fields_required"],
    })
}

// ── Document stability ─────────────────────────────────────────────

#[test]
fn doc_exists_and_has_required_sections() {
    let doc = load_doc();
    for section in &[
        "## Purpose",
        "## Contract Artifacts",
        "## Abuse Scenarios",
        "## Revocation Drills",
        "## Audit Evidence",
        "## Drift Detection",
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
        "cargo test -p asupersync --test authority_flow_audit_contract --features test-internals",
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
        "authority-flow-audit-v1"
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

// ── Abuse scenarios ────────────────────────────────────────────────

#[test]
fn abuse_scenarios_are_nonempty() {
    let art = load_artifact();
    let scenarios = art["abuse_scenarios"].as_array().unwrap();
    assert!(scenarios.len() >= 6, "must have at least 6 abuse scenarios");
}

#[test]
fn abuse_scenario_ids_are_unique() {
    let art = load_artifact();
    let scenarios = art["abuse_scenarios"].as_array().unwrap();
    let ids: Vec<&str> = scenarios
        .iter()
        .map(|s| s["scenario_id"].as_str().unwrap())
        .collect();
    let mut deduped = ids.clone();
    deduped.sort_unstable();
    deduped.dedup();
    assert_eq!(
        ids.len(),
        deduped.len(),
        "abuse scenario_ids must be unique"
    );
}

#[test]
fn abuse_scenarios_have_afa_prefix() {
    let art = load_artifact();
    let scenarios = art["abuse_scenarios"].as_array().unwrap();
    for scenario in scenarios {
        let sid = scenario["scenario_id"].as_str().unwrap();
        assert!(
            sid.starts_with("AFA-"),
            "abuse scenario '{sid}' must start with AFA-"
        );
    }
}

#[test]
fn abuse_scenarios_all_expect_deny() {
    let art = load_artifact();
    let scenarios = art["abuse_scenarios"].as_array().unwrap();
    for scenario in scenarios {
        let sid = scenario["scenario_id"].as_str().unwrap();
        let outcome = scenario["expected_outcome"].as_str().unwrap();
        assert_eq!(
            outcome, "deny",
            "{sid}: all abuse scenarios must expect deny"
        );
    }
}

#[test]
fn abuse_scenarios_have_mitigations() {
    let art = load_artifact();
    let scenarios = art["abuse_scenarios"].as_array().unwrap();
    for scenario in scenarios {
        let sid = scenario["scenario_id"].as_str().unwrap();
        let mitigation = scenario["mitigation"].as_str().unwrap();
        assert!(
            !mitigation.is_empty(),
            "{sid}: must have non-empty mitigation"
        );
    }
}

#[test]
fn abuse_scenarios_cover_key_attacks() {
    let art = load_artifact();
    let scenarios = art["abuse_scenarios"].as_array().unwrap();
    let ids: HashSet<&str> = scenarios
        .iter()
        .map(|s| s["scenario_id"].as_str().unwrap())
        .collect();
    for required in &[
        "AFA-CONFUSED-DEPUTY",
        "AFA-STALE-TOKEN",
        "AFA-OVER-DELEGATION",
        "AFA-REPLAY-ATTACK",
        "AFA-REVOCATION-RACE",
        "AFA-SANDBOX-ESCAPE",
    ] {
        assert!(
            ids.contains(required),
            "must have abuse scenario {required}"
        );
    }
}

// ── Revocation drills ──────────────────────────────────────────────

#[test]
fn revocation_drills_are_nonempty() {
    let art = load_artifact();
    let drills = art["revocation_drills"].as_array().unwrap();
    assert!(drills.len() >= 3, "must have at least 3 revocation drills");
}

#[test]
fn revocation_drill_ids_are_unique() {
    let art = load_artifact();
    let drills = art["revocation_drills"].as_array().unwrap();
    let ids: Vec<&str> = drills
        .iter()
        .map(|d| d["drill_id"].as_str().unwrap())
        .collect();
    let mut deduped = ids.clone();
    deduped.sort_unstable();
    deduped.dedup();
    assert_eq!(ids.len(), deduped.len(), "drill_ids must be unique");
}

#[test]
fn revocation_drills_have_rd_prefix() {
    let art = load_artifact();
    let drills = art["revocation_drills"].as_array().unwrap();
    for drill in drills {
        let did = drill["drill_id"].as_str().unwrap();
        assert!(did.starts_with("RD-"), "drill '{did}' must start with RD-");
    }
}

#[test]
fn revocation_drills_have_steps() {
    let art = load_artifact();
    let drills = art["revocation_drills"].as_array().unwrap();
    for drill in drills {
        let did = drill["drill_id"].as_str().unwrap();
        let steps = drill["steps"].as_array().unwrap();
        assert!(steps.len() >= 3, "{did}: must have at least 3 steps");
    }
}

#[test]
fn revocation_drills_have_zero_latency() {
    let art = load_artifact();
    let drills = art["revocation_drills"].as_array().unwrap();
    for drill in drills {
        let did = drill["drill_id"].as_str().unwrap();
        let latency = drill["expected_latency_ms"].as_u64().unwrap();
        assert_eq!(
            latency, 0,
            "{did}: revocation must have zero expected latency (synchronous)"
        );
    }
}

#[test]
fn revocation_drills_include_cascade_and_expiry() {
    let art = load_artifact();
    let drills = art["revocation_drills"].as_array().unwrap();
    let ids: HashSet<&str> = drills
        .iter()
        .map(|d| d["drill_id"].as_str().unwrap())
        .collect();
    assert!(
        ids.contains("RD-CASCADE-REVOKE"),
        "must have RD-CASCADE-REVOKE"
    );
    assert!(ids.contains("RD-EXPIRY-AUTO"), "must have RD-EXPIRY-AUTO");
}

// ── Audit evidence requirements ────────────────────────────────────

#[test]
fn audit_evidence_requirements_are_nonempty() {
    let art = load_artifact();
    let evidence = art["audit_evidence_requirements"].as_array().unwrap();
    assert!(
        evidence.len() >= 3,
        "must have at least 3 audit evidence requirements"
    );
}

#[test]
fn audit_evidence_ids_are_unique() {
    let art = load_artifact();
    let evidence = art["audit_evidence_requirements"].as_array().unwrap();
    let ids: Vec<&str> = evidence
        .iter()
        .map(|e| e["evidence_id"].as_str().unwrap())
        .collect();
    let mut deduped = ids.clone();
    deduped.sort_unstable();
    deduped.dedup();
    assert_eq!(ids.len(), deduped.len(), "evidence_ids must be unique");
}

#[test]
fn audit_evidence_has_ae_prefix() {
    let art = load_artifact();
    let evidence = art["audit_evidence_requirements"].as_array().unwrap();
    for ev in evidence {
        let eid = ev["evidence_id"].as_str().unwrap();
        assert!(
            eid.starts_with("AE-"),
            "evidence '{eid}' must start with AE-"
        );
    }
}

#[test]
fn audit_evidence_has_log_fields() {
    let art = load_artifact();
    let evidence = art["audit_evidence_requirements"].as_array().unwrap();
    for ev in evidence {
        let eid = ev["evidence_id"].as_str().unwrap();
        let fields = ev["log_fields"].as_array().unwrap();
        assert!(
            !fields.is_empty(),
            "{eid}: must have at least one log field"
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

// ── Drift detection ────────────────────────────────────────────────

#[test]
fn drift_detection_sources_exist_and_are_non_mutating() {
    let art = load_artifact();
    let drift = &art["drift_detection"];

    assert!(
        drift["description"]
            .as_str()
            .is_some_and(|text| text.contains("ambient-authority")),
        "drift detector should describe the capability/Cx drift surface"
    );

    let source_paths = drift["source_paths"]
        .as_array()
        .expect("drift detector must list source paths");
    assert!(
        source_paths.len() >= 5,
        "drift detector should tie the contract to multiple source artifacts"
    );
    for path in source_paths {
        let path = path.as_str().expect("source path must be string");
        assert!(
            std::path::Path::new(path).exists(),
            "drift source path must exist: {path}"
        );
    }

    let safety = &drift["safety"];
    assert_eq!(safety["non_mutating"].as_bool(), Some(true));
    assert_eq!(safety["cargo_must_be_rch"].as_bool(), Some(true));
    assert_eq!(safety["beads_mutated"].as_bool(), Some(false));
    assert_eq!(safety["agent_mail_mutated"].as_bool(), Some(false));
    assert_eq!(
        safety["branch_or_worktree_operations"].as_bool(),
        Some(false)
    );
}

#[test]
fn drift_detection_covers_mitigation_and_evidence_drift() {
    let art = load_artifact();
    let drift = &art["drift_detection"];

    let required_prefixes: HashSet<&str> = drift["required_rule_prefixes"]
        .as_array()
        .expect("required rule prefixes must be array")
        .iter()
        .map(|prefix| prefix.as_str().expect("prefix must be string"))
        .collect();
    for prefix in ["ATT-", "REV-", "MEM-", "RA-", "CVT-"] {
        assert!(
            required_prefixes.contains(prefix),
            "drift detector must require rule prefix {prefix}"
        );
    }

    let check_ids: HashSet<&str> = drift["checks"]
        .as_array()
        .expect("drift checks must be array")
        .iter()
        .map(|check| check["check_id"].as_str().expect("check id must be string"))
        .collect();
    for check_id in [
        "AFD-SOURCE-PATHS-EXIST",
        "AFD-MITIGATION-RULE-PREFIXES",
        "AFD-STRUCTURED-FIELDS-COVER-EVIDENCE",
    ] {
        assert!(
            check_ids.contains(check_id),
            "drift detector missing check {check_id}"
        );
    }

    let structured: HashSet<&str> = art["structured_log_fields_required"]
        .as_array()
        .expect("structured fields must be array")
        .iter()
        .map(|field| field.as_str().expect("field must be string"))
        .collect();
    for evidence in art["audit_evidence_requirements"]
        .as_array()
        .expect("evidence requirements must be array")
    {
        let evidence_id = evidence["evidence_id"]
            .as_str()
            .expect("evidence id must be string");
        let has_logged_field = evidence["log_fields"]
            .as_array()
            .expect("log fields must be array")
            .iter()
            .any(|field| {
                field
                    .as_str()
                    .is_some_and(|field| structured.contains(field))
            });
        assert!(
            has_logged_field,
            "{evidence_id}: at least one evidence field must be in structured_log_fields_required"
        );
    }
}

#[test]
fn drift_detection_projection_matches_golden() {
    assert_eq!(
        drift_detection_projection(),
        load_drift_golden(),
        "authority-flow drift projection changed; update the golden only after reviewing the contract drift semantics"
    );
}

#[test]
fn drift_detection_projection_matches_golden_text() {
    let mut actual = serde_json::to_string_pretty(&drift_detection_projection())
        .expect("drift projection must serialize to JSON");
    actual.push('\n');

    assert_eq!(
        actual,
        load_drift_golden_text(),
        "authority-flow drift projection text changed; update the golden only after reviewing ordering and formatting drift"
    );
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
        "RCH_LOCAL_FALLBACK_PATTERN=",
        r#"grep -Eiq "$RCH_LOCAL_FALLBACK_PATTERN""#,
        "[RCH\\] local",
        "falling back to local",
        "local fallback",
        "fallback to local",
        "executing locally",
        "validation_passed",
        "authority-flow-audit-smoke-bundle-v1",
        "authority-flow-audit-smoke-run-report-v1",
    ] {
        assert!(runner.contains(token), "runner missing token: {token}");
    }
    assert!(
        !runner.contains("eval "),
        "runner must avoid string-based eval execution"
    );
}

// ── Functional: abuse scenarios and revocation drills with real tokens ──

const SEAM_A: &str = "controller:seam-A";
const SEAM_B: &str = "controller:seam-B";

fn issuer_key() -> AuthKey {
    AuthKey::from_seed(73)
}

fn grant() -> MacaroonToken {
    MacaroonToken::mint(&issuer_key(), SEAM_A, "authority-flow-audit")
}

fn narrowed(token: &MacaroonToken, caveat: CaveatPredicate) -> MacaroonToken {
    token.clone().try_add_caveat(caveat).unwrap()
}

fn action(name: &str) -> CaveatPredicate {
    CaveatPredicate::Custom("action".into(), name.into())
}

fn no_revocations() -> RevocationSet {
    RevocationSet::issuer(RevocationLimits::default())
}

/// What the holder of a seam does with a token. The error is the rule that refused it.
fn verify_at(
    seam: &str,
    token: &MacaroonToken,
    context: &VerificationContext,
    revocations: &RevocationSet,
) -> Result<(), &'static str> {
    token
        .verify_unrevoked_for_identifier(&issuer_key(), seam, context, &[], revocations)
        .map_err(|error| error.rule())
}

/// Two tokens in the hands of an attacker: what one says, under the signature of the other.
fn with_signature_of(fields: &MacaroonToken, signed: &MacaroonToken) -> MacaroonToken {
    let signature = signed.signature().as_bytes();
    let mut bytes = fields.to_binary();
    let start = bytes.len() - signature.len();
    bytes[start..].copy_from_slice(signature);
    MacaroonToken::from_binary(&bytes).unwrap()
}

#[test]
fn abuse_confused_deputy_denied() {
    let (token, context, set) = (grant(), VerificationContext::new(), no_revocations());
    assert_eq!(verify_at(SEAM_A, &token, &context, &set), Ok(()));
    assert_eq!(
        verify_at(SEAM_B, &token, &context, &set),
        Err("identifier"),
        "confused deputy must be denied"
    );
    let other_seam = MacaroonToken::mint(&AuthKey::from_seed(74), SEAM_B, "attacker");
    let renamed = with_signature_of(&other_seam, &token);
    assert_eq!(
        verify_at(SEAM_B, &renamed, &context, &set),
        Err("signature")
    );
}

#[test]
fn abuse_stale_token_denied() {
    let token = narrowed(&grant(), CaveatPredicate::TimeBefore(10));
    let set = no_revocations();
    let at = |time| verify_at(SEAM_A, &token, &time, &set);
    assert_eq!(at(VerificationContext::new().with_time(9)), Ok(()));
    for late in [10, 15] {
        assert_eq!(
            at(VerificationContext::new().with_time(late)),
            Err("caveat"),
            "stale token must be denied"
        );
    }
    // A verifier that cannot tell the time does not guess.
    assert_eq!(at(VerificationContext::new()), Err("caveat"));
}

#[test]
fn abuse_over_delegation_denied() {
    let root = grant();
    let parent = narrowed(&root, action("observe"));
    let set = no_revocations();
    let observe = VerificationContext::new().with_custom("action", "observe");
    let administer = VerificationContext::new().with_custom("action", "administer");
    assert_eq!(verify_at(SEAM_A, &parent, &observe, &set), Ok(()));
    assert_eq!(verify_at(SEAM_A, &parent, &administer, &set), Err("caveat"));

    // A caveat that grants more takes the rest away as well.
    let child = narrowed(&parent, action("administer"));
    for context in [&observe, &administer] {
        assert_eq!(
            verify_at(SEAM_A, &child, context, &set),
            Err("caveat"),
            "over-delegation must be denied"
        );
    }
    // Without the restriction the signature does not fit, whichever it is taken from.
    let exchanged = narrowed(&root, action("administer"));
    for widened in [
        with_signature_of(&root, &parent),
        with_signature_of(&root, &child),
        with_signature_of(&exchanged, &parent),
        with_signature_of(&exchanged, &child),
    ] {
        assert_eq!(
            verify_at(SEAM_A, &widened, &administer, &set),
            Err("signature"),
            "a restriction cannot be taken off"
        );
    }
}

#[test]
fn abuse_replay_single_use_denied() {
    let token = narrowed(&grant(), CaveatPredicate::MaxUses(1));
    let set = no_revocations();
    let mut uses: HashMap<[u8; 32], u32> = HashMap::new();
    let mut present = |token: &MacaroonToken| {
        let count = uses.entry(token.replay_key()).or_default();
        *count += 1;
        let context = VerificationContext::new().with_use_count(*count);
        verify_at(SEAM_A, token, &context, &set)
    };

    assert_eq!(present(&token), Ok(()), "first use must succeed");
    assert_eq!(present(&token), Err("caveat"), "replay must be denied");
    // The location is not signed. Other bytes with another one are still the same token.
    let mut bytes = token.to_binary();
    let location = bytes
        .windows(9)
        .position(|window| window == b"authority")
        .unwrap();
    bytes[location] = b'A';
    let disguised = MacaroonToken::from_binary(&bytes).unwrap();
    assert_ne!(disguised.location(), token.location());
    assert!(disguised.verify_signature(&issuer_key()));
    assert_eq!(present(&disguised), Err("caveat"), "replay must be denied");
}

#[test]
fn abuse_depth_bypass_denied() {
    let (context, set) = (VerificationContext::new(), no_revocations());
    let mut deepest = grant();
    let refusal = loop {
        match deepest
            .clone()
            .try_add_caveat(CaveatPredicate::RegionScope(1))
        {
            Ok(child) => deepest = child,
            Err(refusal) => break refusal,
        }
    };
    let max = deepest.caveat_count();
    assert_eq!(
        refusal,
        AttenuationError::TooManyCaveats {
            actual: max + 1,
            max
        }
    );
    let region = VerificationContext::new().with_region(1);
    assert_eq!(verify_at(SEAM_A, &deepest, &region, &set), Ok(()));

    // The unchecked function goes deeper. The chain is right, and it does not help.
    let deeper = deepest.add_caveat(CaveatPredicate::RegionScope(1));
    assert!(deeper.verify_signature(&issuer_key()));
    for context in [&region, &context] {
        assert_eq!(
            verify_at(SEAM_A, &deeper, context, &set),
            Err("signature"),
            "depth bypass must be denied"
        );
    }
    assert!(MacaroonToken::from_binary(&deeper.to_binary()).is_none());
}

#[test]
fn abuse_ambient_authority_denied() {
    let runtime = RuntimeBuilder::current_thread()
        .require_spawn_authorization(issuer_key())
        .build()
        .unwrap();
    runtime.block_on(async {
        let root = Cx::current().unwrap();
        assert!(
            matches!(
                root.spawn(|_| async {}),
                Err(SpawnError::AuthorizationDenied { .. })
            ),
            "ambient authority must be denied"
        );
        let identifier = format!("spawn:region_{}", root.region_id().as_u64());
        let token = MacaroonToken::mint(&issuer_key(), &identifier, "authority-flow-audit");
        let holder = root.clone().with_macaroon(token);
        let mut task = holder.spawn(|_| async { 7 }).unwrap();
        assert_eq!(task.join(&root).await.unwrap(), 7);
    });
}

#[test]
fn drill_forged_token_denied() {
    let token = narrowed(&grant(), CaveatPredicate::TimeBefore(100));
    let context = VerificationContext::new().with_time(50);
    let set = no_revocations();
    let bytes = token.to_binary();
    let mut accepted = 0;
    for at in 0..bytes.len() {
        let mut forged = bytes.clone();
        forged[at] ^= 1;
        let Some(forged) = MacaroonToken::from_binary(&forged) else {
            continue;
        };
        if verify_at(SEAM_A, &forged, &context, &set).is_ok() {
            assert_eq!(
                (forged.identifier(), forged.caveats(), forged.signature()),
                (token.identifier(), token.caveats(), token.signature()),
                "byte {at} is signed"
            );
            accepted += 1;
        }
    }
    // Only the location, which is a hint.
    assert_eq!(accepted, token.location().len());

    let foreign = MacaroonToken::mint(&AuthKey::from_seed(74), SEAM_A, "attacker");
    assert_eq!(
        verify_at(SEAM_A, &foreign, &context, &set),
        Err("signature")
    );
}

#[test]
fn drill_single_revoke_immediate() {
    let (context, set) = (VerificationContext::new(), no_revocations());
    let token = grant().try_add_delegation_id([1; 16]).unwrap();
    let other = grant().try_add_delegation_id([2; 16]).unwrap();
    assert_eq!(verify_at(SEAM_A, &token, &context, &set), Ok(()));

    set.revoke(&issuer_key(), &token).unwrap();
    assert_eq!(verify_at(SEAM_A, &token, &context, &set), Err("revoked"));
    assert_eq!(verify_at(SEAM_A, &other, &context, &set), Ok(()));
    let copy = MacaroonToken::from_binary(&token.to_binary()).unwrap();
    assert_eq!(verify_at(SEAM_A, &copy, &context, &set), Err("revoked"));
}

#[test]
fn drill_cascade_revoke_descendants() {
    let context = VerificationContext::new()
        .with_time(1)
        .with_region(1)
        .with_custom("action", "observe");
    let root = grant().try_add_delegation_id([1; 16]).unwrap();
    let child = narrowed(&root, action("observe"));
    let grandchild = narrowed(&child, CaveatPredicate::RegionScope(1));
    let other = narrowed(&grant(), action("observe"));

    let issuer = no_revocations();
    issuer.revoke(&issuer_key(), &root).unwrap();
    // The set names the root alone. A verifier in another process learns of it by an epoch.
    assert_eq!(issuer.len(), 1);
    let epoch = issuer.sign_epoch(&issuer_key(), 1).unwrap();
    let remote = RevocationSet::follower(
        issuer_key(),
        Duration::from_secs(1),
        RevocationLimits::default(),
    );
    let now = RevocationClocks {
        issuer_ms: 1,
        verifier_ms: 1,
    };
    remote.accept_epoch(&epoch, now).unwrap();

    for set in [&issuer, &remote] {
        let verify = |token| verify_at(SEAM_A, token, &context, set);
        assert_eq!(verify(&root), Err("revoked"));
        assert_eq!(verify(&child), Err("revoked"), "child must be revoked");
        assert_eq!(
            verify(&grandchild),
            Err("revoked"),
            "grandchild must be revoked"
        );
        // Neither does it help to derive another one now.
        let later = narrowed(&grandchild, CaveatPredicate::TimeBefore(9));
        assert_eq!(verify(&later), Err("revoked"));
        assert_eq!(verify(&other), Ok(()), "another grant must stay valid");
    }
}

#[test]
fn drill_expiry_auto_deny() {
    let set = no_revocations();
    let token = narrowed(&grant(), CaveatPredicate::TimeBefore(100));
    // A child cannot outlive its parent.
    let child = narrowed(&token, CaveatPredicate::TimeBefore(1_000));
    for token in [&token, &child] {
        assert_eq!(token.expires_before_ms(), Some(100));
        for (time, expected) in [(50, Ok(())), (99, Ok(())), (100, Err("caveat"))] {
            let context = VerificationContext::new().with_time(time);
            assert_eq!(verify_at(SEAM_A, token, &context, &set), expected);
        }
    }

    // A revocation is not forgotten while the token could still be used.
    set.revoke(&issuer_key(), &token).unwrap();
    assert_eq!(set.forget_expired(99), 0);
    let context = VerificationContext::new().with_time(99);
    assert_eq!(verify_at(SEAM_A, &child, &context, &set), Err("revoked"));
    assert_eq!(set.forget_expired(100), 1);
}

#[test]
fn drill_revocation_survives_a_restart() {
    let context = VerificationContext::new().with_time(1);
    let token = grant().try_add_delegation_id([1; 16]).unwrap();
    let issuer = no_revocations();
    issuer.revoke(&issuer_key(), &token).unwrap();
    let last_epoch = issuer.sign_epoch(&issuer_key(), 1).unwrap();
    drop(issuer);

    // A verifier that comes back refuses everybody until it has heard from the issuer.
    let verifier = RevocationSet::follower(
        issuer_key(),
        Duration::from_secs(1),
        RevocationLimits::default(),
    );
    assert_eq!(
        verify_at(SEAM_A, &grant(), &context, &verifier),
        Err("stale revocations")
    );
    let issuer =
        RevocationSet::resume(&issuer_key(), &last_epoch, RevocationLimits::default()).unwrap();
    let now = RevocationClocks {
        issuer_ms: 2,
        verifier_ms: 1,
    };
    let epoch = issuer.sign_epoch(&issuer_key(), 2).unwrap();
    verifier.accept_epoch(&epoch, now).unwrap();
    for set in [&issuer, &verifier] {
        assert_eq!(verify_at(SEAM_A, &token, &context, set), Err("revoked"));
        assert_eq!(verify_at(SEAM_A, &grant(), &context, set), Ok(()));
    }
}

// ── Functional: cross-artifact consistency ──────────────────────────

#[test]
fn abuse_mitigations_reference_known_rules() {
    let art = load_artifact();
    let scenarios = art["abuse_scenarios"].as_array().unwrap();

    // Known rule prefixes from other artifacts
    let known_prefixes = ["ATT-", "REV-", "MEM-", "RA-", "CR-", "CVT-"];

    for scenario in scenarios {
        let sid = scenario["scenario_id"].as_str().unwrap();
        let mitigation = scenario["mitigation"].as_str().unwrap();
        let references_known = known_prefixes.iter().any(|p| mitigation.contains(p));
        assert!(
            references_known,
            "{sid}: mitigation must reference a known rule prefix"
        );
    }
}

// ── Functional: controller integration ──────────────────────────────

#[test]
fn controller_rollback_produces_audit_trail() {
    use asupersync::runtime::kernel::{
        ControllerBudget, ControllerMode, ControllerRegistration, ControllerRegistry,
        RollbackReason, SNAPSHOT_VERSION,
    };

    let mut registry = ControllerRegistry::new();
    let reg = ControllerRegistration {
        name: "audit-trail-test".to_string(),
        min_version: SNAPSHOT_VERSION,
        max_version: SNAPSHOT_VERSION,
        required_fields: vec!["ready_queue_len".to_string()],
        target_seams: vec!["AA01-SEAM-SCHED-CANCEL-STREAK".to_string()],
        initial_mode: ControllerMode::Shadow,
        proof_artifact_id: None,
        budget: ControllerBudget::default(),
    };
    let id = registry.register(reg).unwrap();

    // Promote to Canary
    for _ in 0..10 {
        registry.advance_epoch();
        registry.update_calibration(id, 0.95);
    }
    let _ = registry.try_promote(id, ControllerMode::Canary);

    // Rollback
    let cmd = registry.rollback(id, RollbackReason::ManualRollback);
    assert!(cmd.is_some());

    // Evidence ledger should contain rollback entry
    let ledger = registry.evidence_ledger();
    assert!(
        ledger.iter().any(|e| matches!(
            &e.event,
            asupersync::runtime::kernel::LedgerEvent::RolledBack { .. }
        )),
        "evidence ledger must record rollback"
    );
}
