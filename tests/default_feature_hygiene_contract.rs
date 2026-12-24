use std::collections::{BTreeMap, BTreeSet};
use std::fs;

const CARGO_TOML: &str = "Cargo.toml";
const README: &str = "README.md";
const AGENTS: &str = "AGENTS.md";

fn feature_arrays(manifest: &str) -> BTreeMap<String, Vec<String>> {
    let mut in_features = false;
    let mut rows = BTreeMap::new();
    let mut statement = String::new();

    for raw_line in manifest.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_features = line == "[features]";
            statement.clear();
            continue;
        }
        if !in_features || line.is_empty() || line.starts_with('#') {
            continue;
        }

        if !statement.is_empty() {
            statement.push(' ');
        }
        statement.push_str(line);
        if !statement.contains('=') || !statement.trim_end().ends_with(']') {
            continue;
        }

        let Some((key, raw_values)) = statement.split_once('=') else {
            statement.clear();
            continue;
        };
        let key = key.trim().to_string();
        let raw_values = raw_values.trim();
        if !raw_values.starts_with('[') || !raw_values.ends_with(']') {
            statement.clear();
            continue;
        }

        let values = raw_values
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split(',')
            .filter_map(|value| {
                let value = value.trim().trim_matches('"');
                (!value.is_empty()).then(|| value.to_string())
            })
            .collect::<Vec<_>>();
        rows.insert(key, values);
        statement.clear();
    }

    rows
}

#[test]
fn default_features_do_not_enable_test_internals_for_downstream_consumers() {
    let manifest = fs::read_to_string(CARGO_TOML).expect("read Cargo.toml");
    let features = feature_arrays(&manifest);
    let default = features.get("default").expect("default feature row");

    // `runtime-core` and `native-runtime` are empty compatibility markers for the
    // planned runtime module split (0967799e0). They are default so that default
    // builds keep those modules once the split gates them (asupersync-bi2462.138).
    // `process` preserves child-process support in the explicit slim profile.
    // Existing bare no-default consumers retain it too; the downstream compiler
    // cells in tests/fixtures/process-gate-consumer cover both selections.
    assert_eq!(
        default,
        &vec![
            "proc-macros".to_string(),
            "nightly-outcome-try".to_string(),
            "runtime-core".to_string(),
            "native-runtime".to_string(),
            "process".to_string(),
        ],
        "default features must stay production-safe; test-internals is opt-in"
    );
    for marker in ["runtime-core", "native-runtime"] {
        assert!(
            features.get(marker).is_some_and(Vec::is_empty),
            "default compatibility marker `{marker}` must stay empty until its module gate exists"
        );
    }
    assert!(
        !default.iter().any(|feature| feature == "test-internals"),
        "test-internals must never be in the default feature set"
    );
    assert!(
        features
            .get("test-internals")
            .expect("test-internals feature row")
            .iter()
            .any(|feature| feature == "dep:visibility"),
        "test-internals should remain the explicit gate for visibility widening"
    );
}

#[test]
fn docs_match_default_feature_policy() {
    let readme = fs::read_to_string(README).expect("read README.md");
    let agents = fs::read_to_string(AGENTS).expect("read AGENTS.md");

    assert!(
        readme
            .contains("| `test-internals` | Expose test-only helpers (not for production) | No |"),
        "README feature table must document test-internals as non-default"
    );
    assert!(
        readme.contains("default production\nfeature set is intentionally limited")
            && readme.contains("`proc-macros` plus\n`nightly-outcome-try`")
            && readme.contains("`runtime-core` and\n`native-runtime`"),
        "README must explain the production default feature boundary"
    );
    assert!(
        agents.contains(
            "default = [\"proc-macros\", \"nightly-outcome-try\", \"runtime-core\", \"native-runtime\", \"process\"]"
        ),
        "AGENTS feature summary must match the manifest default and not put test-internals in default"
    );
}

/// Features that only select tests of this repository. The README does not list them.
const INTERNAL_FEATURES: [&str; 10] = [
    "channel-mpsc-select-e2e",
    "ci-cross-platform",
    "cross-subsystem-recovery-e2e",
    "distributed-hash-snapshot-recovery-e2e",
    "h3-websocket-e2e",
    "legacy-internal-test-harnesses",
    "obligation-cleanup-e2e",
    "raptorq-roundtrip-e2e",
    "real-service-e2e",
    "serialization-golden-harnesses",
];

/// Features without a row in the README's table, and rows without a feature.
fn feature_table_gaps(manifest: &str, readme: &str) -> (Vec<String>, Vec<String>) {
    let table = readme.split("### Feature Flags\n").nth(1);
    let table = table.expect("README feature section");
    let rows: BTreeSet<String> = table
        .lines()
        .take_while(|line| !line.starts_with('#'))
        .filter_map(|line| line.strip_prefix("| `")?.split_once("` |"))
        .map(|(name, _)| name.to_string())
        .collect();
    let mut features = feature_arrays(manifest);
    features.remove("default");
    for internal in INTERNAL_FEATURES {
        assert!(
            features.remove(internal).is_some(),
            "{internal} is no longer a feature; take it off INTERNAL_FEATURES"
        );
    }
    let features: BTreeSet<String> = features.into_keys().collect();
    (
        features.difference(&rows).cloned().collect(),
        rows.difference(&features).cloned().collect(),
    )
}

/// A feature that nobody finds is one that people build again (asupersync-bi2462.282).
#[test]
fn every_feature_is_in_the_readme_table() {
    let manifest = fs::read_to_string(CARGO_TOML).expect("read Cargo.toml");
    let readme = fs::read_to_string(README).expect("read README.md");
    let (without_row, without_feature) = feature_table_gaps(&manifest, &readme);
    assert!(
        without_row.is_empty(),
        "say in the README's feature table what these do: {without_row:?}"
    );
    assert!(
        without_feature.is_empty(),
        "the README's feature table names features that do not exist: {without_feature:?}"
    );

    let planted = manifest.replacen("[features]\n", "[features]\nplanted = []\n", 1);
    let (without_row, _) = feature_table_gaps(&planted, &readme);
    assert_eq!(without_row, ["planted"]);
}
