#![allow(missing_docs)]

//! A value that `docs/tokio_*` states as measured needs a result file.
//!
//! In March 2026 these documents published a readiness score, benchmark verdicts and migration
//! results that nobody had measured, and their guarding tests required those sentences to be there
//! (`asupersync-bi2462.221`). This test asks the opposite question of every percentage, latency,
//! throughput, factor, score, "n of m" and verdict:
//!
//! - It needs `[evidence: PATH]` on its line. PATH is a JSON result file in this repository with
//!   `commit` (40 hex digits), `machine` and `samples` (at least 1).
//! - It needs none if a comparison sign directly before it makes it a limit, if the line says
//!   "estimate, not measured", or if its section is listed in [`NOT_RESULTS`].
//! - Wording that says a limit was reached makes it a result again, in a listed section too.
//!
//! A new section is not listed, so its values fail until somebody has looked at them.
//!
//! What a green run does not show: that a listed section holds no false number, or that a
//! statement without a value is true. Sizes and durations of a minute and more are not checked;
//! in these documents they are settings and deadlines.

use std::path::{Path, PathBuf};

/// Sections whose numbers are limits, weights, settings, counts or examples: document and start of
/// the heading. An empty heading stands for the whole document.
const NOT_RESULTS: &[(&str, &str)] = &[
    ("tokio_adapter_performance_budgets.md", ""),
    ("tokio_capability_evidence_map.md", "4. Summary"),
    ("tokio_capability_risk_register.md", "5. Aggregate"),
    ("tokio_compatibility_crate_scaffolding_policy.md", "4.1"),
    (
        "tokio_compatibility_governance_deprecation_policy.md",
        "5.2",
    ),
    ("tokio_db_messaging_integration_contract.md", "INT-TXN-01"),
    ("tokio_db_messaging_unit_test_matrix_contract.md", "4."),
    (
        "tokio_db_pool_transaction_observability_contracts.md",
        "C-POOL-02",
    ),
    ("tokio_diagnostics_ux_hardening_contract.md", "3.2"),
    ("tokio_diagnostics_ux_hardening_contract.md", "6.2"),
    ("tokio_evidence_checklist.md", "4.2"),
    ("tokio_external_validation_benchmark_packs.md", "5.1"),
    ("tokio_fs_process_signal_conformance_faults.md", "7."),
    ("tokio_fs_process_signal_unit_test_matrix.md", "4.2"),
    ("tokio_functional_parity_contracts.md", "C05"),
    ("tokio_ga_readiness_checklist_launch_review.md", "2.1"),
    ("tokio_ga_readiness_checklist_launch_review.md", "6."),
    ("tokio_gap_scoring_rubric.md", ""),
    ("tokio_gap_wave_classification.md", ""),
    ("tokio_incident_response_rollback_playbooks.md", "3.1"),
    ("tokio_io_conformance_performance_gates.json", ""),
    ("tokio_io_conformance_performance_gates.md", ""),
    ("tokio_io_track_conformance_and_performance_gates.md", "4."),
    ("tokio_nonfunctional_closure_criteria.md", ""),
    ("tokio_operator_enablement_pack.md", "2.2.3"),
    ("tokio_parity_dashboard.md", "2. Track Parity"),
    ("tokio_quic_h3_interop_matrix.md", "9.1"),
    ("tokio_quic_h3_soak_adversarial.json", ""),
    ("tokio_quic_h3_soak_adversarial.md", ""),
    ("tokio_release_channels_stabilization_policy.md", ""),
    ("tokio_replacement_claim_rfc.md", "3.2"),
    ("tokio_replacement_claim_rfc.md", "7.2"),
    ("tokio_replacement_claim_rfc.md", "8.1"),
    ("tokio_replacement_claim_rfc.md", "9. Invariant"),
    ("tokio_replacement_readiness_gate_aggregator.md", ""),
    ("tokio_replacement_roadmap.md", "Phase C"),
    ("tokio_retry_idempotency_failure_contracts.md", "C-RTY-01"),
    ("tokio_t6_migration_packs.md", ""),
    ("tokio_track_performance_regression_budgets.md", ""),
    ("tokio_unit_quality_threshold_contract.md", "2.1"),
    ("tokio_web_grpc_parity_map.md", "5.4"),
    ("tokio_web_grpc_parity_map.md", "5.5"),
];

/// Units that make a number a value. Longer ones first.
const UNITS: &[&str] = &[
    "msg/sec", "ops/sec", "req/s", "MB/s", "GB/s", "ns", "us", "µs", "ms", "%", "x", "×", "s",
];

/// A table cell with only one of these is a result.
const VERDICTS: &[&str] = &[
    "PASS",
    "BETTER",
    "EQUIVALENT",
    "ACCEPTABLE",
    "GA-ready",
    "Clean",
];

/// Wording that presents a limit as reached. Whole words only: "metric" is not "met".
const REACHED: &[&str] = &[
    "achieved",
    "reached",
    "passed",
    "met",
    "meets",
    "succeeded",
    "confirmed",
    "outperformed",
    "observed",
    "measured at",
    "faster than",
];

/// The values of one line, each with the byte offset where it starts.
fn values(line: &str) -> Vec<(usize, String)> {
    let bytes = line.as_bytes();
    let is_score = line.to_lowercase().contains("score");
    let mut found = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let inside_word =
            at > 0 && (bytes[at - 1].is_ascii_alphanumeric() || b"._".contains(&bytes[at - 1]));
        if !bytes[at].is_ascii_digit() || inside_word {
            at += 1;
            continue;
        }
        let start = at;
        while at < bytes.len()
            && (bytes[at].is_ascii_digit()
                || (b".,".contains(&bytes[at])
                    && bytes.get(at + 1).is_some_and(u8::is_ascii_digit)))
        {
            at += 1;
        }
        let number = &line[start..at];
        let score = is_score
            && number
                .strip_prefix("0.")
                .is_some_and(|digits| digits.len() > 1 && !digits.contains('.'));
        if let Some(end) = unit_end(line, at)
            .or_else(|| ratio_end(line, number, at))
            .or_else(|| score.then_some(at))
        {
            found.push((start, line[start..end].to_owned()));
            at = end;
        }
    }
    if line.starts_with('|') {
        let mut offset = 0;
        for cell in line.split('|') {
            if VERDICTS.contains(&cell.trim()) {
                found.push((offset, cell.trim().to_owned()));
            }
            offset += cell.len() + 1;
        }
    }
    found
}

fn unit_end(line: &str, at: usize) -> Option<usize> {
    let rest = &line[at..];
    let gap = usize::from(rest.starts_with(' '));
    UNITS.iter().find_map(|unit| {
        let after = rest[gap..].strip_prefix(unit)?;
        let word_ends = !after.starts_with(|c: char| c.is_alphanumeric() || c == '_');
        let adjacent = gap == 0 || !matches!(*unit, "x" | "s");
        (word_ends && adjacent).then_some(at + gap + unit.len())
    })
}

/// `7/8` and `7 of 8`, but not a date, a list like `1/2/3`, a pair of error codes or of IDs (`IC-01/02`).
fn ratio_end(line: &str, number: &str, at: usize) -> Option<usize> {
    let rest = &line[at..];
    let gap = ["/", " of "]
        .iter()
        .find(|sign| rest.starts_with(**sign))?
        .len();
    let digits = rest[gap..].bytes().take_while(u8::is_ascii_digit).count();
    let end = at + gap + digits;
    if number.len() > 1 && number.starts_with('0') {
        return None;
    }
    let part: u64 = number.parse().ok()?;
    let whole: u64 = line[at + gap..end].parse().ok()?;
    let ends = !line[end..].starts_with(|c: char| c == '/' || c.is_alphanumeric());
    (part <= whole && whole <= 1000 && ends).then_some(end)
}

fn is_result(doc: &str, section: &str, line: &str, start: usize) -> bool {
    let lower = line.to_lowercase();
    if lower.contains("estimate, not measured") {
        return false;
    }
    let listed = NOT_RESULTS
        .iter()
        .any(|(name, heading)| *name == doc && section.starts_with(heading));
    let words = lower.replace(|c: char| !c.is_alphanumeric(), " ");
    let reached = REACHED
        .iter()
        .any(|word| format!(" {words} ").contains(&format!(" {word} ")));
    let limit = line[..start]
        .trim_end()
        .ends_with(['<', '>', '=', '≤', '≥', '±']);
    reached || !(listed || limit)
}

/// Why the file PATH does not support a value, or `None` if it does.
fn evidence_gap(root: &Path, path: &str) -> Option<String> {
    let Ok(text) = std::fs::read_to_string(root.join(path)) else {
        return Some(format!("{path} cannot be read"));
    };
    let Ok(result) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Some(format!("{path} is not JSON"));
    };
    let commit = result["commit"].as_str().unwrap_or("");
    if commit.len() != 40 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(format!("{path} names no commit"));
    }
    if result["machine"].as_str().unwrap_or("").trim().is_empty() {
        return Some(format!("{path} names no machine"));
    }
    if result["samples"].as_u64().unwrap_or(0) == 0 {
        return Some(format!("{path} has no sample count"));
    }
    None
}

/// One line for each value that is stated as measured and has no usable result file.
fn unsupported(root: &Path, doc: &str, text: &str) -> Vec<String> {
    let mut section = "";
    let mut fenced = false;
    let mut gaps = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
        } else if !fenced && line.starts_with('#') {
            section = line.trim_start_matches('#').trim();
        }
        let gap = line
            .split_once("[evidence: ")
            .and_then(|(_, rest)| rest.split_once(']'))
            .map_or_else(
                || Some("no result file".to_owned()),
                |(path, _)| evidence_gap(root, path.trim_matches('`')),
            );
        let Some(gap) = gap else { continue };
        for (start, value) in values(line) {
            if is_result(doc, section, line, start) {
                gaps.push(format!("{doc}:{} [{section}] {value}: {gap}", index + 1));
            }
        }
    }
    gaps
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn documents() -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = std::fs::read_dir(root().join("docs"))
        .expect("docs/ is readable")
        .map(|entry| entry.expect("entry of docs/ is readable").path())
        .filter_map(|path| {
            let name = path.file_name()?.to_str()?.to_owned();
            let extension = path.extension()?.to_str()?;
            if !name.starts_with("tokio_") || !matches!(extension, "md" | "json") {
                return None;
            }
            let text = std::fs::read_to_string(&path).expect("document is UTF-8");
            Some((name, text))
        })
        .collect();
    found.sort();
    found
}

#[test]
fn every_measured_value_has_a_result_file() {
    let documents = documents();
    assert!(documents.len() > 50, "only {} documents", documents.len());
    let gaps: Vec<String> = documents
        .iter()
        .flat_map(|(doc, text)| unsupported(&root(), doc, text))
        .collect();
    assert!(
        gaps.is_empty(),
        "{} values are stated as measured without a result file:\n{}",
        gaps.len(),
        gaps.join("\n")
    );
}

#[test]
fn every_listed_section_exists() {
    let documents = documents();
    for (name, heading) in NOT_RESULTS {
        let text = documents
            .iter()
            .find_map(|(doc, text)| (doc == name).then_some(text))
            .unwrap_or_else(|| panic!("{name} does not exist"));
        let exists = text.lines().any(|line| {
            line.starts_with('#') && line.trim_start_matches('#').trim().starts_with(heading)
        });
        assert!(
            exists || heading.is_empty(),
            "{name} has no section {heading:?}"
        );
    }
}

#[test]
fn a_planted_result_without_a_file_is_found() {
    for (line, value) in [
        ("**Aggregate Score: 0.9045**", "0.9045"),
        ("The p99 is 1.2x of the baseline.", "1.2x"),
        ("| BM-01 TCP echo | BETTER |", "BETTER"),
        ("| T2 (I/O) | Full | 100% |", "100%"),
        ("| Migration lab | 48 of 48 KPIs |", "48 of 48"),
        ("| Handshake | 4/5 | works |", "4/5"),
        ("Spawn takes 1.5 us, ten times less than before.", "1.5 us"),
    ] {
        let text = format!("# Report\n\n## 1. New section\n\n{line}\n");
        assert_eq!(
            unsupported(&root(), "tokio_new_report.md", &text),
            [format!(
                "tokio_new_report.md:5 [1. New section] {value}: no result file"
            )]
        );
    }
}

#[test]
fn a_limit_is_no_result_until_it_is_written_as_reached() {
    let doc = "tokio_track_performance_regression_budgets.md";
    let budget = "## 3.2 Budget Rows\n\n| `PB-04` | throughput | `-8%` | `-15%` |\n";
    assert_eq!(unsupported(&root(), doc, budget), [""; 0]);
    let limit = "## New\n\nThe p99 latency must stay <= 20 ms.\n";
    assert_eq!(unsupported(&root(), "tokio_new.md", limit), [""; 0]);
    let guess = "## New\n\nAbout 30% of services use it (estimate, not measured).\n";
    assert_eq!(unsupported(&root(), "tokio_new.md", guess), [""; 0]);

    let metric = "## 3.2 Budget Rows\n\n| This metric may fall by 8% | IC-01/02 |\n";
    assert_eq!(unsupported(&root(), doc, metric), [""; 0]);

    let reached = "## 3.2 Budget Rows\n\n| `PB-04` | throughput | budget of 8% met |\n";
    assert_eq!(unsupported(&root(), doc, reached).len(), 1);
    let reached = "## New\n\nThe p99 latency reached <= 20 ms.\n";
    assert_eq!(unsupported(&root(), "tokio_new.md", reached).len(), 1);
}

#[test]
fn only_a_complete_result_file_supports_a_value() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("tokio_measured_claims_census");
    std::fs::create_dir_all(&dir).expect("create the test directory");
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let text = "## New\n\n| Spawn | 1.5 us | [evidence: `result.json`] |\n";
    let gap = |content: &str| {
        std::fs::write(dir.join("result.json"), content).expect("write the result file");
        unsupported(&dir, "tokio_new.md", text)
    };
    let complete = format!(r#"{{"commit":"{commit}","machine":"hz3","samples":30}}"#);
    assert_eq!(gap(&complete), [""; 0]);
    for (content, reason) in [
        ("fast".to_owned(), "is not JSON"),
        (complete.replace(commit, "main"), "names no commit"),
        (complete.replace("hz3", " "), "names no machine"),
        (complete.replace("30", "0"), "has no sample count"),
        (complete.replace("samples", "runs"), "has no sample count"),
    ] {
        assert_eq!(
            gap(&content),
            [format!("tokio_new.md:3 [New] 1.5 us: result.json {reason}")]
        );
    }
    let missing = text.replace("result.json", "missing.json");
    assert_eq!(
        unsupported(&dir, "tokio_new.md", &missing),
        ["tokio_new.md:3 [New] 1.5 us: missing.json cannot be read"]
    );
}
