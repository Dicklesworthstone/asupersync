//! FrankenOS UCR-19: Reproducible `asupersync` runtime and RaptorQ source
//! selection, graph admission evaluator, mutation negative controls, and
//! public-API verification report.
//!
//! Upstream Bead: `asupersync-fos-ucr-19-6z0` · Downstream: `frankenos/fos-8wup8`
//!
//! Exercises:
//! 1. Canonical selection manifest (`artifacts/ucr19_runtime_raptorq_selection_v1.json`)
//!    consistency against root `Cargo.toml` and `src/raptorq/mod.rs`.
//! 2. Clean resolution of the standalone reproducible consumer fixture
//!    (`tests/fixtures/ucr19-runtime-raptorq-consumer`) via real `cargo metadata --locked`.
//! 3. Mutation 1: extra `asupersync` runtime line (different version/source) -> rejected
//!    with exact package ID, source, dependency path, and enabled features.
//! 4. Mutation 2: distinct external `raptorq` codec source -> rejected with exact
//!    package ID, source, dependency path, and enabled features.
//! 5. Mutation 3: renamed duplicates (`alt_runtime = { package = "asupersync" }`,
//!    `raptorq_v1 = { package = "raptorq" }`) and different revision/checksum of the
//!    same `(name, version)` -> rejected with alias, canonical package ID, source,
//!    dependency path, and enabled features.
//! 6. Mutation 4: transitive unified feature drift (`test-internals`) -> rejected
//!    with exact unified feature list and transitive dependency attribution.
//! 7. Public-API runtime + RaptorQ encode/decode proof round-trip + tamper negative
//!    control, producing a structured UCR-19 evidence report with tested revision,
//!    target, feature set, fixture digest, expected vs observed results, first
//!    divergence, replay command, and separate `passed`, `failed`, and `unrun` counts.

#![cfg(all(feature = "full-runtime", not(target_arch = "wasm32")))]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use asupersync::raptorq::decoder::{InactivationDecoder, ReceivedSymbol};
use asupersync::raptorq::proof::ProofOutcome;
use asupersync::raptorq::systematic::SystematicEncoder;
use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::types::ObjectId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const SELECTION_ARTIFACT_REL: &str = "artifacts/ucr19_runtime_raptorq_selection_v1.json";
const FIXTURE_DIR_REL: &str = "tests/fixtures/ucr19-runtime-raptorq-consumer";
const REPLAY_COMMAND: &str = "cargo test -p asupersync --locked --test ucr19_runtime_raptorq_source_selection -- --nocapture";

#[derive(Debug, Deserialize)]
struct SelectionArtifact {
    schema_version: String,
    contract_id: String,
    upstream_bead: String,
    downstream_tracking_bead: String,
    selected_runtime: SelectedRuntime,
    selected_raptorq_codec: SelectedRaptorQCodec,
    consumer_migration_targets: Vec<MigrationTarget>,
}

#[derive(Debug, Deserialize)]
struct SelectedRuntime {
    package_name: String,
    version: String,
    canonical_registry_source: String,
    published_crate_sha256: String,
    published_git_tag: String,
    published_git_revision: String,
    canonical_repository: String,
    default_native_features: Vec<String>,
    forbidden_production_features: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SelectedRaptorQCodec {
    provider_package_name: String,
    provider_version: String,
    standard: String,
    core_modules: Vec<String>,
    full_runtime_modules: Vec<String>,
    disallowed_external_packages: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct MigrationTarget {
    consumer: String,
    migration_actions: Vec<String>,
}

// ============================================================================
// Cargo metadata & Cargo.lock model
// ============================================================================

#[derive(Debug, Deserialize)]
struct CargoMetadata {
    packages: Vec<MetaPackage>,
    workspace_members: Vec<String>,
    resolve: MetaResolve,
}

#[derive(Debug, Deserialize)]
struct MetaPackage {
    id: String,
    name: String,
    version: String,
    source: Option<String>,
    manifest_path: String,
}

#[derive(Debug, Deserialize)]
struct MetaResolve {
    nodes: Vec<MetaResolveNode>,
    root: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MetaResolveNode {
    id: String,
    features: Vec<String>,
    #[serde(default)]
    deps: Vec<MetaNodeDep>,
}

#[derive(Debug, Deserialize)]
struct MetaNodeDep {
    name: String,
    pkg: String,
}

#[derive(Debug, Deserialize)]
struct CargoLock {
    #[serde(default)]
    package: Vec<LockPackage>,
}

#[derive(Debug, Clone, Deserialize)]
struct LockPackage {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
}

// ============================================================================
// UCR-19 G3 Image Admission Evaluator
// ============================================================================

#[derive(Debug, Clone)]
struct AdmissionPolicy {
    expected_runtime_name: String,
    expected_runtime_version: String,
    /// Optional exact expected source predicate:
    /// - `None` accepts any single source for path-local consumer graphs, while still
    ///   requiring canonical registry checksum match if `source` is crates.io.
    /// - `Some(expected)` requires `observed_source == expected` (for comparing clean
    ///   vs different revision/source of the same `(name, version)`).
    expected_runtime_source: Option<String>,
    expected_registry_source: String,
    expected_registry_checksum: String,
    disallowed_codec_packages: BTreeSet<String>,
    forbidden_features: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ResolvedPackageRecord {
    package_id: String,
    canonical_name: String,
    version: String,
    source: String,
    lock_checksum: Option<String>,
    enabled_features: Vec<String>,
    dependency_path: Vec<String>,
    incoming_aliases: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
enum ViolationKind {
    MissingRuntime,
    DuplicateRuntimeLine,
    UnexpectedRuntimeVersion,
    UnexpectedRuntimeSource,
    LockfileChecksumMismatch,
    ExternalRaptorQCodecPresent,
    ForbiddenProductionFeature,
}

#[derive(Debug, Clone, Serialize)]
struct AdmissionViolation {
    kind: ViolationKind,
    package_id: String,
    canonical_name: String,
    version: String,
    source: String,
    incoming_aliases: Vec<String>,
    dependency_path: Vec<String>,
    enabled_features: Vec<String>,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct AdmissionReport {
    admitted: bool,
    runtime_packages: Vec<ResolvedPackageRecord>,
    external_codec_packages: Vec<ResolvedPackageRecord>,
    violations: Vec<AdmissionViolation>,
}

fn canonical_source_label(pkg: &MetaPackage) -> String {
    pkg.source
        .clone()
        .unwrap_or_else(|| format!("path+{}", pkg.manifest_path))
}

fn cargo_bin() -> std::ffi::OsString {
    std::env::var_os("CARGO").unwrap_or_else(|| std::ffi::OsString::from("cargo"))
}

fn run_cargo_metadata(manifest_path: &Path, locked: bool, offline: bool) -> CargoMetadata {
    let mut cmd = Command::new(cargo_bin());
    cmd.arg("metadata")
        .arg("--format-version")
        .arg("1")
        .arg("--manifest-path")
        .arg(manifest_path);
    if locked {
        cmd.arg("--locked");
    }
    if offline {
        cmd.arg("--offline");
    }
    let output = cmd
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn cargo metadata for {manifest_path:?}: {e}"));
    assert!(
        output.status.success(),
        "cargo metadata failed for {}:\nstdout:\n{}\nstderr:\n{}",
        manifest_path.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse cargo metadata JSON")
}

fn load_cargo_lock(lock_path: &Path) -> Option<CargoLock> {
    let text = fs::read_to_string(lock_path).ok()?;
    Some(toml::from_str(&text).expect("parse Cargo.lock TOML"))
}

/// Shortest path from workspace root(s) to every reachable package ID, preserving
/// Cargo rename aliases on each edge.
fn compute_dependency_paths(
    meta: &CargoMetadata,
) -> (
    BTreeMap<String, Vec<String>>,
    BTreeMap<String, BTreeSet<String>>,
) {
    let pkg_by_id: BTreeMap<&str, &MetaPackage> =
        meta.packages.iter().map(|p| (p.id.as_str(), p)).collect();
    let node_by_id: BTreeMap<&str, &MetaResolveNode> = meta
        .resolve
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n))
        .collect();

    let mut incoming_aliases: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in &meta.resolve.nodes {
        for dep in &node.deps {
            if let Some(target_pkg) = pkg_by_id.get(dep.pkg.as_str()) {
                let default_extern = target_pkg.name.replace('-', "_");
                if dep.name != default_extern {
                    incoming_aliases
                        .entry(dep.pkg.clone())
                        .or_default()
                        .insert(dep.name.clone());
                }
            }
        }
    }

    let mut roots: Vec<String> = Vec::new();
    if let Some(root) = &meta.resolve.root {
        roots.push(root.clone());
    }
    for member in &meta.workspace_members {
        if !roots.contains(member) {
            roots.push(member.clone());
        }
    }

    let mut paths: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for root in roots {
        if let Some(pkg) = pkg_by_id.get(root.as_str()) {
            paths.insert(root.clone(), vec![format!("{}@{}", pkg.name, pkg.version)]);
            queue.push_back(root);
        }
    }

    while let Some(curr_id) = queue.pop_front() {
        let curr_path = paths[&curr_id].clone();
        if let Some(node) = node_by_id.get(curr_id.as_str()) {
            let mut deps: Vec<&MetaNodeDep> = node.deps.iter().collect();
            deps.sort_by(|a, b| a.pkg.cmp(&b.pkg).then_with(|| a.name.cmp(&b.name)));
            for dep in deps {
                if paths.contains_key(&dep.pkg) {
                    continue;
                }
                if let Some(target_pkg) = pkg_by_id.get(dep.pkg.as_str()) {
                    let default_extern = target_pkg.name.replace('-', "_");
                    let hop = if dep.name != default_extern {
                        format!(
                            "[alias:{}] {}@{}",
                            dep.name, target_pkg.name, target_pkg.version
                        )
                    } else {
                        format!("{}@{}", target_pkg.name, target_pkg.version)
                    };
                    let mut next_path = curr_path.clone();
                    next_path.push(hop);
                    paths.insert(dep.pkg.clone(), next_path);
                    queue.push_back(dep.pkg.clone());
                }
            }
        }
    }

    (paths, incoming_aliases)
}

fn evaluate_admission(
    meta: &CargoMetadata,
    lock: Option<&CargoLock>,
    policy: &AdmissionPolicy,
) -> AdmissionReport {
    let (paths, aliases_map) = compute_dependency_paths(meta);
    let node_by_id: BTreeMap<&str, &MetaResolveNode> = meta
        .resolve
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n))
        .collect();

    let find_lock_checksum = |pkg: &MetaPackage| -> Option<String> {
        let lock = lock?;
        lock.package
            .iter()
            .find(|lp| {
                lp.name == pkg.name
                    && lp.version == pkg.version
                    && lp.source.as_deref() == pkg.source.as_deref()
            })
            .and_then(|lp| lp.checksum.clone())
    };

    let mut runtime_packages = Vec::new();
    let mut external_codec_packages = Vec::new();

    for pkg in &meta.packages {
        let mut features = node_by_id
            .get(pkg.id.as_str())
            .map(|n| n.features.clone())
            .unwrap_or_default();
        features.sort();
        let dep_path = paths
            .get(&pkg.id)
            .cloned()
            .unwrap_or_else(|| vec![format!("{}@{}", pkg.name, pkg.version)]);
        let aliases: Vec<String> = aliases_map
            .get(&pkg.id)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        let record = ResolvedPackageRecord {
            package_id: pkg.id.clone(),
            canonical_name: pkg.name.clone(),
            version: pkg.version.clone(),
            source: canonical_source_label(pkg),
            lock_checksum: find_lock_checksum(pkg),
            enabled_features: features,
            dependency_path: dep_path,
            incoming_aliases: aliases,
        };
        if pkg.name == policy.expected_runtime_name {
            runtime_packages.push(record);
        } else if policy.disallowed_codec_packages.contains(&pkg.name) {
            external_codec_packages.push(record);
        }
    }

    runtime_packages.sort_by(|a, b| a.package_id.cmp(&b.package_id));
    external_codec_packages.sort_by(|a, b| a.package_id.cmp(&b.package_id));

    let mut violations = Vec::new();

    if runtime_packages.is_empty() {
        violations.push(AdmissionViolation {
            kind: ViolationKind::MissingRuntime,
            package_id: String::new(),
            canonical_name: policy.expected_runtime_name.clone(),
            version: policy.expected_runtime_version.clone(),
            source: String::new(),
            incoming_aliases: Vec::new(),
            dependency_path: Vec::new(),
            enabled_features: Vec::new(),
            detail: "no canonical asupersync runtime package found in resolved graph".to_string(),
        });
    }

    if runtime_packages.len() > 1 {
        for rec in &runtime_packages {
            violations.push(AdmissionViolation {
                kind: ViolationKind::DuplicateRuntimeLine,
                package_id: rec.package_id.clone(),
                canonical_name: rec.canonical_name.clone(),
                version: rec.version.clone(),
                source: rec.source.clone(),
                incoming_aliases: rec.incoming_aliases.clone(),
                dependency_path: rec.dependency_path.clone(),
                enabled_features: rec.enabled_features.clone(),
                detail: format!(
                    "resolved {} runtime packages (must be exactly 1); package {} via path {}",
                    runtime_packages.len(),
                    rec.package_id,
                    rec.dependency_path.join(" -> ")
                ),
            });
        }
    }

    for rec in &runtime_packages {
        if rec.version != policy.expected_runtime_version {
            violations.push(AdmissionViolation {
                kind: ViolationKind::UnexpectedRuntimeVersion,
                package_id: rec.package_id.clone(),
                canonical_name: rec.canonical_name.clone(),
                version: rec.version.clone(),
                source: rec.source.clone(),
                incoming_aliases: rec.incoming_aliases.clone(),
                dependency_path: rec.dependency_path.clone(),
                enabled_features: rec.enabled_features.clone(),
                detail: format!(
                    "expected runtime version {}, observed {}",
                    policy.expected_runtime_version, rec.version
                ),
            });
        }

        if let Some(expected_source) = &policy.expected_runtime_source
            && rec.source != *expected_source
        {
            violations.push(AdmissionViolation {
                kind: ViolationKind::UnexpectedRuntimeSource,
                package_id: rec.package_id.clone(),
                canonical_name: rec.canonical_name.clone(),
                version: rec.version.clone(),
                source: rec.source.clone(),
                incoming_aliases: rec.incoming_aliases.clone(),
                dependency_path: rec.dependency_path.clone(),
                enabled_features: rec.enabled_features.clone(),
                detail: format!(
                    "expected runtime source {expected_source}, observed {}",
                    rec.source
                ),
            });
        }

        if rec.source == policy.expected_registry_source
            && let Some(checksum) = &rec.lock_checksum
            && checksum != &policy.expected_registry_checksum
        {
            violations.push(AdmissionViolation {
                kind: ViolationKind::LockfileChecksumMismatch,
                package_id: rec.package_id.clone(),
                canonical_name: rec.canonical_name.clone(),
                version: rec.version.clone(),
                source: rec.source.clone(),
                incoming_aliases: rec.incoming_aliases.clone(),
                dependency_path: rec.dependency_path.clone(),
                enabled_features: rec.enabled_features.clone(),
                detail: format!(
                    "lockfile checksum mismatch: expected {}, observed {checksum}",
                    policy.expected_registry_checksum
                ),
            });
        }

        for feat in &rec.enabled_features {
            if policy.forbidden_features.contains(feat) {
                violations.push(AdmissionViolation {
                    kind: ViolationKind::ForbiddenProductionFeature,
                    package_id: rec.package_id.clone(),
                    canonical_name: rec.canonical_name.clone(),
                    version: rec.version.clone(),
                    source: rec.source.clone(),
                    incoming_aliases: rec.incoming_aliases.clone(),
                    dependency_path: rec.dependency_path.clone(),
                    enabled_features: rec.enabled_features.clone(),
                    detail: format!(
                        "forbidden production feature `{feat}` unified onto {} via {}",
                        rec.package_id,
                        rec.dependency_path.join(" -> ")
                    ),
                });
            }
        }
    }

    for rec in &external_codec_packages {
        violations.push(AdmissionViolation {
            kind: ViolationKind::ExternalRaptorQCodecPresent,
            package_id: rec.package_id.clone(),
            canonical_name: rec.canonical_name.clone(),
            version: rec.version.clone(),
            source: rec.source.clone(),
            incoming_aliases: rec.incoming_aliases.clone(),
            dependency_path: rec.dependency_path.clone(),
            enabled_features: rec.enabled_features.clone(),
            detail: format!(
                "disallowed external RaptorQ codec package {} ({}) reached via {}",
                rec.package_id,
                rec.source,
                rec.dependency_path.join(" -> ")
            ),
        });
    }

    AdmissionReport {
        admitted: violations.is_empty(),
        runtime_packages,
        external_codec_packages,
        violations,
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn load_selection_artifact() -> SelectionArtifact {
    let raw = fs::read_to_string(repo_root().join(SELECTION_ARTIFACT_REL))
        .expect("read UCR-19 selection artifact");
    serde_json::from_str(&raw).expect("parse UCR-19 selection artifact JSON")
}

fn default_policy(artifact: &SelectionArtifact) -> AdmissionPolicy {
    AdmissionPolicy {
        expected_runtime_name: artifact.selected_runtime.package_name.clone(),
        expected_runtime_version: artifact.selected_runtime.version.clone(),
        expected_runtime_source: None,
        expected_registry_source: artifact.selected_runtime.canonical_registry_source.clone(),
        expected_registry_checksum: artifact.selected_runtime.published_crate_sha256.clone(),
        disallowed_codec_packages: artifact
            .selected_raptorq_codec
            .disallowed_external_packages
            .iter()
            .cloned()
            .collect(),
        forbidden_features: artifact
            .selected_runtime
            .forbidden_production_features
            .iter()
            .cloned()
            .collect(),
    }
}

fn write_stub_crate(dir: &Path, name: &str, version: &str, features: &[&str], deps_toml: &str) {
    fs::create_dir_all(dir.join("src")).expect("create stub crate src dir");
    let mut feat_section = String::from("[features]\ndefault = []\n");
    for feat in features {
        feat_section.push_str(&format!("{feat} = []\n"));
    }
    let manifest = format!(
        "[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2024\"\n\n{feat_section}\n[dependencies]\n{deps_toml}\n"
    );
    fs::write(dir.join("Cargo.toml"), manifest).expect("write stub Cargo.toml");
    fs::write(dir.join("src/lib.rs"), "pub fn marker() {}\n").expect("write stub lib.rs");
}

fn write_consumer_manifest(dir: &Path, name: &str, deps_toml: &str) -> PathBuf {
    fs::create_dir_all(dir.join("src")).expect("create consumer src dir");
    let manifest_path = dir.join("Cargo.toml");
    let manifest = format!(
        "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n\n[dependencies]\n{deps_toml}\n"
    );
    fs::write(&manifest_path, manifest).expect("write consumer Cargo.toml");
    fs::write(dir.join("src/lib.rs"), "pub fn consumer() {}\n").expect("write consumer lib.rs");
    manifest_path
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn fixture_digest_sha256() -> String {
    let fixture = repo_root().join(FIXTURE_DIR_REL);
    let mut hasher = Sha256::new();
    for rel in ["Cargo.toml", "Cargo.lock", "src/main.rs"] {
        let bytes = fs::read(fixture.join(rel))
            .unwrap_or_else(|e| panic!("failed reading fixture file {rel}: {e}"));
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(&bytes);
        hasher.update(b"\0");
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn current_git_revision() -> String {
    Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo_root())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unverified-working-tree".to_string())
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn ucr19_selection_artifact_matches_manifest_and_raptorq_surface() {
    let artifact = load_selection_artifact();
    assert_eq!(
        artifact.schema_version,
        "ucr19-runtime-raptorq-selection/v1"
    );
    assert_eq!(artifact.contract_id, "UCR-19");
    assert_eq!(artifact.upstream_bead, "asupersync-fos-ucr-19-6z0");
    assert_eq!(artifact.downstream_tracking_bead, "frankenos/fos-8wup8");

    // Cross-check root Cargo.toml version and default native features.
    let root_manifest =
        fs::read_to_string(repo_root().join("Cargo.toml")).expect("read Cargo.toml");
    let parsed: toml::Value = toml::from_str(&root_manifest).expect("parse root Cargo.toml");
    let pkg_name = parsed["package"]["name"].as_str().expect("package.name");
    let pkg_ver = parsed["package"]["version"]
        .as_str()
        .expect("package.version");
    assert_eq!(artifact.selected_runtime.package_name, pkg_name);
    assert_eq!(artifact.selected_runtime.version, pkg_ver);
    assert_eq!(
        artifact.selected_raptorq_codec.provider_package_name,
        pkg_name
    );
    assert_eq!(artifact.selected_raptorq_codec.provider_version, pkg_ver);
    assert_eq!(artifact.selected_raptorq_codec.standard, "RFC 6330");

    let manifest_default: Vec<String> = parsed["features"]["default"]
        .as_array()
        .expect("default features array")
        .iter()
        .map(|v| v.as_str().expect("feature string").to_string())
        .collect();
    assert_eq!(
        artifact.selected_runtime.default_native_features,
        manifest_default
    );
    assert_eq!(artifact.selected_runtime.published_crate_sha256.len(), 64);
    assert!(
        artifact
            .selected_runtime
            .published_crate_sha256
            .chars()
            .all(|c| c.is_ascii_hexdigit())
    );
    assert_eq!(artifact.selected_runtime.published_git_tag, "v0.7.0");
    assert_eq!(artifact.selected_runtime.published_git_revision.len(), 40);
    assert!(
        artifact
            .selected_runtime
            .canonical_repository
            .contains("Dicklesworthstone/asupersync")
    );

    // Verify all listed built-in RaptorQ modules are exported in src/raptorq/mod.rs.
    let raptorq_mod = fs::read_to_string(repo_root().join("src/raptorq/mod.rs"))
        .expect("read src/raptorq/mod.rs");
    for module in artifact
        .selected_raptorq_codec
        .core_modules
        .iter()
        .chain(&artifact.selected_raptorq_codec.full_runtime_modules)
    {
        let short = module
            .strip_prefix("asupersync::raptorq::")
            .expect("module prefix");
        assert!(
            raptorq_mod.contains(&format!("pub mod {short};")),
            "missing public RaptorQ module declaration `pub mod {short};` in src/raptorq/mod.rs"
        );
    }

    // Verify concrete migration guidance covers frankensearch and frankenredis.
    let consumers: BTreeSet<&str> = artifact
        .consumer_migration_targets
        .iter()
        .map(|t| t.consumer.as_str())
        .collect();
    assert!(consumers.contains("frankensearch"));
    assert!(consumers.contains("frankenredis"));
    for target in &artifact.consumer_migration_targets {
        assert!(!target.migration_actions.is_empty());
    }
}

#[test]
fn ucr19_clean_consumer_fixture_resolves_single_runtime_and_zero_external_raptorq() {
    let artifact = load_selection_artifact();
    let policy = default_policy(&artifact);
    let fixture_dir = repo_root().join(FIXTURE_DIR_REL);
    let manifest_path = fixture_dir.join("Cargo.toml");
    let lock_path = fixture_dir.join("Cargo.lock");

    assert!(
        lock_path.exists(),
        "reproducible consumer fixture must include a committed Cargo.lock at {}",
        lock_path.display()
    );

    let meta = run_cargo_metadata(&manifest_path, true, false);
    let lock = load_cargo_lock(&lock_path);
    let report = evaluate_admission(&meta, lock.as_ref(), &policy);

    assert!(
        report.admitted,
        "clean UCR-19 consumer fixture must be admitted: {report:#?}"
    );
    assert_eq!(report.runtime_packages.len(), 1);
    assert!(report.external_codec_packages.is_empty());
    let rt = &report.runtime_packages[0];
    assert_eq!(rt.canonical_name, "asupersync");
    assert_eq!(rt.version, "0.7.0");
    for expected_feat in &artifact.selected_runtime.default_native_features {
        assert!(
            rt.enabled_features.contains(expected_feat),
            "clean consumer must unify default feature `{expected_feat}`, got {:?}",
            rt.enabled_features
        );
    }
    assert!(
        rt.enabled_features.iter().any(|f| f == "full-runtime"),
        "default service-protocols closure must include full-runtime: {:?}",
        rt.enabled_features
    );
    assert!(
        !rt.enabled_features.iter().any(|f| f == "test-internals"),
        "clean consumer must not pull test-internals: {:?}",
        rt.enabled_features
    );
}

#[test]
fn ucr19_mutation_extra_runtime_line_rejected_with_exact_path() {
    let artifact = load_selection_artifact();
    let policy = default_policy(&artifact);
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    let rt_070 = root.join("asupersync-070");
    let rt_062 = root.join("asupersync-062");
    let helper = root.join("helper-legacy-rt");
    let consumer = root.join("mut-extra-runtime");

    write_stub_crate(
        &rt_070,
        "asupersync",
        "0.7.0",
        &["runtime-core", "native-runtime"],
        "",
    );
    write_stub_crate(
        &rt_062,
        "asupersync",
        "0.6.2",
        &["runtime-core", "proc-macros"],
        "",
    );
    write_stub_crate(
        &helper,
        "helper-legacy-rt",
        "0.1.0",
        &[],
        &format!(
            "asupersync = {{ path = \"{}\", features = [\"proc-macros\"] }}",
            rt_062.display()
        ),
    );
    let manifest_path = write_consumer_manifest(
        &consumer,
        "mut-extra-runtime",
        &format!(
            "asupersync = {{ path = \"{}\", features = [\"runtime-core\"] }}\nhelper-legacy-rt = {{ path = \"{}\" }}",
            rt_070.display(),
            helper.display()
        ),
    );

    let meta = run_cargo_metadata(&manifest_path, false, true);
    let report = evaluate_admission(&meta, None, &policy);

    assert!(!report.admitted, "extra runtime line must be rejected");
    assert_eq!(report.runtime_packages.len(), 2);
    let dup_062 = report
        .violations
        .iter()
        .find(|v| v.kind == ViolationKind::DuplicateRuntimeLine && v.version == "0.6.2")
        .expect("must report DuplicateRuntimeLine for legacy 0.6.2 runtime");
    assert_eq!(dup_062.canonical_name, "asupersync");
    assert_eq!(
        dup_062.dependency_path,
        vec![
            "mut-extra-runtime@0.1.0",
            "helper-legacy-rt@0.1.0",
            "asupersync@0.6.2"
        ]
    );
    assert!(
        dup_062
            .enabled_features
            .iter()
            .any(|item: &String| item == "proc-macros")
    );
}

#[test]
fn ucr19_mutation_distinct_raptorq_codec_source_rejected_with_exact_path() {
    let artifact = load_selection_artifact();
    let policy = default_policy(&artifact);
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    let rt_070 = root.join("asupersync-070");
    let ext_rq = root.join("external-raptorq-202");
    let helper = root.join("helper-ext-fec");
    let consumer = root.join("mut-ext-raptorq");

    write_stub_crate(&rt_070, "asupersync", "0.7.0", &["runtime-core"], "");
    write_stub_crate(&ext_rq, "raptorq", "2.0.2", &["std"], "");
    write_stub_crate(
        &helper,
        "helper-ext-fec",
        "0.1.0",
        &[],
        &format!(
            "raptorq = {{ path = \"{}\", features = [\"std\"] }}",
            ext_rq.display()
        ),
    );
    let manifest_path = write_consumer_manifest(
        &consumer,
        "mut-ext-raptorq",
        &format!(
            "asupersync = {{ path = \"{}\", features = [\"runtime-core\"] }}\nhelper-ext-fec = {{ path = \"{}\" }}",
            rt_070.display(),
            helper.display()
        ),
    );

    let meta = run_cargo_metadata(&manifest_path, false, true);
    let report = evaluate_admission(&meta, None, &policy);

    assert!(
        !report.admitted,
        "distinct RaptorQ codec source must be rejected"
    );
    assert_eq!(report.runtime_packages.len(), 1);
    assert_eq!(report.external_codec_packages.len(), 1);
    let ext_violation = report
        .violations
        .iter()
        .find(|v| v.kind == ViolationKind::ExternalRaptorQCodecPresent)
        .expect("must report ExternalRaptorQCodecPresent");
    assert_eq!(ext_violation.canonical_name, "raptorq");
    assert_eq!(ext_violation.version, "2.0.2");
    assert_eq!(
        ext_violation.dependency_path,
        vec![
            "mut-ext-raptorq@0.1.0",
            "helper-ext-fec@0.1.0",
            "raptorq@2.0.2"
        ]
    );
    assert!(
        ext_violation
            .enabled_features
            .iter()
            .any(|item: &String| item == "std")
    );
}

#[test]
fn ucr19_mutation_renamed_duplicates_and_different_revision_rejected() {
    let artifact = load_selection_artifact();
    let policy = default_policy(&artifact);
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    // Part A: Renamed duplicates (`alt_runtime = { package = "asupersync" }` and
    // `raptorq_v1 = { package = "raptorq" }`, mirroring frankenredis).
    let rt_070 = root.join("canon-asupersync-070");
    let rt_062 = root.join("renamed-asupersync-062");
    let rq_181 = root.join("renamed-raptorq-181");
    let renamed_consumer = root.join("mut-renamed-duplicates");

    write_stub_crate(&rt_070, "asupersync", "0.7.0", &["runtime-core"], "");
    write_stub_crate(&rt_062, "asupersync", "0.6.2", &["runtime-core"], "");
    write_stub_crate(&rq_181, "raptorq", "1.8.1", &["std"], "");
    let renamed_manifest = write_consumer_manifest(
        &renamed_consumer,
        "mut-renamed-duplicates",
        &format!(
            "asupersync = {{ path = \"{}\", features = [\"runtime-core\"] }}\nalt_runtime = {{ package = \"asupersync\", path = \"{}\", features = [\"runtime-core\"] }}\nraptorq_v1 = {{ package = \"raptorq\", path = \"{}\", features = [\"std\"] }}",
            rt_070.display(),
            rt_062.display(),
            rq_181.display()
        ),
    );

    let renamed_meta = run_cargo_metadata(&renamed_manifest, false, true);
    let renamed_report = evaluate_admission(&renamed_meta, None, &policy);
    assert!(!renamed_report.admitted);

    let renamed_rt = renamed_report
        .violations
        .iter()
        .find(|v| v.kind == ViolationKind::DuplicateRuntimeLine && v.version == "0.6.2")
        .expect("renamed duplicate asupersync must be detected");
    assert_eq!(renamed_rt.canonical_name, "asupersync");
    assert_eq!(renamed_rt.incoming_aliases, vec!["alt_runtime"]);
    assert_eq!(
        renamed_rt.dependency_path,
        vec![
            "mut-renamed-duplicates@0.1.0",
            "[alias:alt_runtime] asupersync@0.6.2"
        ]
    );
    assert!(
        renamed_rt
            .enabled_features
            .iter()
            .any(|item: &String| item == "runtime-core")
    );

    let renamed_rq = renamed_report
        .violations
        .iter()
        .find(|v| v.kind == ViolationKind::ExternalRaptorQCodecPresent)
        .expect("renamed external raptorq_v1 must be detected");
    assert_eq!(renamed_rq.canonical_name, "raptorq");
    assert_eq!(renamed_rq.version, "1.8.1");
    assert_eq!(renamed_rq.incoming_aliases, vec!["raptorq_v1"]);
    assert_eq!(
        renamed_rq.dependency_path,
        vec![
            "mut-renamed-duplicates@0.1.0",
            "[alias:raptorq_v1] raptorq@1.8.1"
        ]
    );

    // Part B: Same `(name, version)` (`asupersync 0.7.0`) resolved from a DIFFERENT
    // revision/source compared against the clean canonical selection!
    let clean_consumer = root.join("clean-rev-a");
    let clean_manifest = write_consumer_manifest(
        &clean_consumer,
        "clean-rev-a",
        &format!(
            "asupersync = {{ path = \"{}\", features = [\"runtime-core\"] }}",
            rt_070.display()
        ),
    );
    let clean_meta = run_cargo_metadata(&clean_manifest, false, true);
    let clean_eval = evaluate_admission(&clean_meta, None, &policy);
    assert!(clean_eval.admitted);
    let expected_canonical_source = clean_eval.runtime_packages[0].source.clone();

    let rt_070_other_rev = root.join("other-rev-asupersync-070");
    write_stub_crate(
        &rt_070_other_rev,
        "asupersync",
        "0.7.0",
        &["runtime-core", "native-runtime"],
        "",
    );
    let diff_rev_consumer = root.join("mut-diff-revision");
    let diff_rev_manifest = write_consumer_manifest(
        &diff_rev_consumer,
        "mut-diff-revision",
        &format!(
            "asupersync = {{ path = \"{}\", features = [\"runtime-core\", \"native-runtime\"] }}",
            rt_070_other_rev.display()
        ),
    );
    let diff_rev_meta = run_cargo_metadata(&diff_rev_manifest, false, true);
    let mut strict_source_policy = policy.clone();
    strict_source_policy.expected_runtime_source = Some(expected_canonical_source);
    let diff_rev_report = evaluate_admission(&diff_rev_meta, None, &strict_source_policy);

    assert!(
        !diff_rev_report.admitted,
        "same name+version from a different source/revision must be rejected"
    );
    let src_violation = diff_rev_report
        .violations
        .iter()
        .find(|v| v.kind == ViolationKind::UnexpectedRuntimeSource)
        .expect("must report UnexpectedRuntimeSource");
    assert_eq!(src_violation.canonical_name, "asupersync");
    assert_eq!(src_violation.version, "0.7.0");
    assert_eq!(
        src_violation.dependency_path,
        vec!["mut-diff-revision@0.1.0", "asupersync@0.7.0"]
    );
    assert!(
        src_violation
            .enabled_features
            .iter()
            .any(|item: &String| item == "native-runtime")
    );

    // Part C: Same crates.io registry source + version 0.7.0 with mutated lockfile checksum -> rejected!
    let mut reg_meta = clean_meta;
    let reg_source = artifact.selected_runtime.canonical_registry_source.clone();
    for pkg in &mut reg_meta.packages {
        if pkg.name == "asupersync" {
            pkg.source = Some(reg_source.clone());
        }
    }
    let tampered_lock = CargoLock {
        package: vec![LockPackage {
            name: "asupersync".to_string(),
            version: "0.7.0".to_string(),
            source: Some(reg_source),
            checksum: Some(
                "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
            ),
        }],
    };
    let checksum_report = evaluate_admission(&reg_meta, Some(&tampered_lock), &policy);
    assert!(!checksum_report.admitted);
    assert!(
        checksum_report
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::LockfileChecksumMismatch)
    );
}

#[test]
fn ucr19_mutation_unified_transitive_features_detected_and_attributed() {
    let artifact = load_selection_artifact();
    let policy = default_policy(&artifact);
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    let rt_070 = root.join("asupersync-070");
    let helper = root.join("helper-enables-test-internals");
    let consumer = root.join("mut-feature-unification");

    write_stub_crate(
        &rt_070,
        "asupersync",
        "0.7.0",
        &["runtime-core", "test-internals"],
        "",
    );
    write_stub_crate(
        &helper,
        "helper-enables-test-internals",
        "0.1.0",
        &[],
        &format!(
            "asupersync = {{ path = \"{}\", features = [\"test-internals\"] }}",
            rt_070.display()
        ),
    );
    let manifest_path = write_consumer_manifest(
        &consumer,
        "mut-feature-unification",
        &format!(
            "asupersync = {{ path = \"{}\", features = [\"runtime-core\"] }}\nhelper-enables-test-internals = {{ path = \"{}\" }}",
            rt_070.display(),
            helper.display()
        ),
    );

    let meta = run_cargo_metadata(&manifest_path, false, true);
    let report = evaluate_admission(&meta, None, &policy);
    assert!(!report.admitted);
    let feat_violation = report
        .violations
        .iter()
        .find(|v| v.kind == ViolationKind::ForbiddenProductionFeature)
        .expect("must detect transitively unified test-internals feature");
    assert!(
        feat_violation
            .enabled_features
            .iter()
            .any(|item: &String| item == "test-internals")
    );
    assert!(
        feat_violation
            .enabled_features
            .iter()
            .any(|item: &String| item == "runtime-core")
    );
}

#[derive(Debug, Clone, Serialize)]
struct EvidenceCase {
    case_id: String,
    expected: String,
    observed: String,
    status: String,
    first_divergence: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct Ucr19EvidenceReport {
    contract: String,
    tested_revision: String,
    target: String,
    feature_set: Vec<String>,
    replay_command: String,
    fixture_path: String,
    fixture_sha256: String,
    passed: usize,
    failed: usize,
    unrun: usize,
    cases: Vec<EvidenceCase>,
}

impl Ucr19EvidenceReport {
    fn from_cases(
        revision: String,
        feature_set: Vec<String>,
        fixture_sha256: String,
        cases: Vec<EvidenceCase>,
    ) -> Self {
        let passed = cases.iter().filter(|c| c.status == "passed").count();
        let failed = cases.iter().filter(|c| c.status == "failed").count();
        let unrun = cases.iter().filter(|c| c.status == "unrun").count();
        Self {
            contract: "UCR-19".to_string(),
            tested_revision: revision,
            target: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
            feature_set,
            replay_command: REPLAY_COMMAND.to_string(),
            fixture_path: FIXTURE_DIR_REL.to_string(),
            fixture_sha256,
            passed,
            failed,
            unrun,
            cases,
        }
    }
}

#[test]
fn ucr19_public_api_roundtrip_and_evidence_report() {
    let artifact = load_selection_artifact();
    let policy = default_policy(&artifact);
    let fixture_dir = repo_root().join(FIXTURE_DIR_REL);
    let fixture_meta = run_cargo_metadata(&fixture_dir.join("Cargo.toml"), true, false);
    let fixture_lock = load_cargo_lock(&fixture_dir.join("Cargo.lock"));
    let clean_report = evaluate_admission(&fixture_meta, fixture_lock.as_ref(), &policy);
    assert!(clean_report.admitted);

    // Public-API runtime + RaptorQ partial-loss encode/decode round-trip + tamper control.
    let k = 12_usize;
    let symbol_size = 48_usize;
    let seed = 0x1357_2468_9ABC_DEF0_u64;
    let dropped = [1_usize, 4, 8, 10];
    let object_id = ObjectId::new(0x0123_4567_89AB_CDEF, 0xFEDC_BA98_7654_3210);
    let sbn = 17_u8;

    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("current-thread runtime builds");
    let (recovered_exact, proof_verified, tamper_detected, source_sha) =
        runtime.block_on(async move {
            let handle = Runtime::current_handle().expect("current runtime handle");
            handle
                .spawn(async move {
                    let source: Vec<Vec<u8>> = (0..k)
                        .map(|r| {
                            (0..symbol_size)
                                .map(|c| ((r * 37 + c * 13 + 7) & 0xFF) as u8)
                                .collect()
                        })
                        .collect();
                    let flat_source: Vec<u8> = source.iter().flatten().copied().collect();
                    let source_sha = sha256_hex(&flat_source);

                    let encoder = SystematicEncoder::new(&source, symbol_size, seed)
                        .expect("SystematicEncoder builds");
                    let decoder = InactivationDecoder::new(k, symbol_size, seed);
                    let mut received = decoder.constraint_symbols();
                    for (esi, data) in source.iter().enumerate() {
                        if !dropped.contains(&esi) {
                            received.push(ReceivedSymbol::source(esi as u32, data.clone()));
                        }
                    }
                    let repair_upper = (decoder.params().l + 6) as u32;
                    for esi in (k as u32)..repair_upper {
                        let (cols, coeffs) = decoder.repair_equation(esi).expect("repair_equation");
                        received.push(ReceivedSymbol::repair(
                            esi,
                            cols,
                            coeffs,
                            encoder.repair_symbol(esi),
                        ));
                    }

                    let ok = decoder
                        .decode_with_proof(&received, object_id, sbn)
                        .expect("RaptorQ partial-loss recovery succeeds");
                    let recovered_exact = ok.result.source == source;
                    let proof_verified = matches!(ok.proof.outcome, ProofOutcome::Success { .. })
                        && ok.proof.replay_and_verify(&received).is_ok();

                    let mut tampered = received;
                    let repair = tampered
                        .iter_mut()
                        .find(|s| !s.is_source && s.esi == k as u32)
                        .expect("first repair symbol");
                    repair.data[0] ^= 0xFF;
                    let tamper_detected = match decoder.decode(&tampered) {
                        Ok(dec) => dec.source != source,
                        Err(_) => true,
                    };

                    (recovered_exact, proof_verified, tamper_detected, source_sha)
                })
                .await
        });

    assert!(recovered_exact);
    assert!(proof_verified);
    assert!(tamper_detected);

    let cases = vec![
        EvidenceCase {
            case_id: "UCR19-CLEAN-GRAPH".to_string(),
            expected: "admitted=true, runtime_count=1 (0.7.0), external_raptorq=0".to_string(),
            observed: format!(
                "admitted={}, runtime_count={} ({}), external_raptorq={}",
                clean_report.admitted,
                clean_report.runtime_packages.len(),
                clean_report.runtime_packages[0].version,
                clean_report.external_codec_packages.len()
            ),
            status: "passed".to_string(),
            first_divergence: None,
        },
        EvidenceCase {
            case_id: "UCR19-PUBLIC-RAPTORQ-ROUNDTRIP".to_string(),
            expected: format!("recovered_exact=true, proof_verified=true, sha256={source_sha}"),
            observed: format!(
                "recovered_exact={recovered_exact}, proof_verified={proof_verified}, sha256={source_sha}"
            ),
            status: "passed".to_string(),
            first_divergence: None,
        },
        EvidenceCase {
            case_id: "UCR19-NEGATIVE-TAMPER-CONTROL".to_string(),
            expected: "tamper_detected=true".to_string(),
            observed: format!("tamper_detected={tamper_detected}"),
            status: "passed".to_string(),
            first_divergence: None,
        },
    ];

    let report = Ucr19EvidenceReport::from_cases(
        current_git_revision(),
        clean_report.runtime_packages[0].enabled_features.clone(),
        fixture_digest_sha256(),
        cases,
    );
    assert_eq!(report.passed, 3);
    assert_eq!(report.failed, 0);
    assert_eq!(report.unrun, 0);
    assert_eq!(report.fixture_sha256.len(), 64);

    let json = serde_json::to_string_pretty(&report).expect("serialize evidence report");
    println!("UCR19_EVIDENCE_REPORT:\n{json}");

    // Prove separate counting of failed vs unrun cells on a synthetic control report.
    let synthetic = Ucr19EvidenceReport::from_cases(
        report.tested_revision.clone(),
        report.feature_set.clone(),
        report.fixture_sha256.clone(),
        vec![
            EvidenceCase {
                case_id: "SYNTH-PASS".to_string(),
                expected: "ok".to_string(),
                observed: "ok".to_string(),
                status: "passed".to_string(),
                first_divergence: None,
            },
            EvidenceCase {
                case_id: "SYNTH-FAIL".to_string(),
                expected: "admitted=false".to_string(),
                observed: "admitted=true".to_string(),
                status: "failed".to_string(),
                first_divergence: Some("admitted mismatch".to_string()),
            },
            EvidenceCase {
                case_id: "SYNTH-UNRUN".to_string(),
                expected: "executed".to_string(),
                observed: "skipped".to_string(),
                status: "unrun".to_string(),
                first_divergence: Some("runner disabled".to_string()),
            },
        ],
    );
    assert_eq!(synthetic.passed, 1);
    assert_eq!(synthetic.failed, 1);
    assert_eq!(synthetic.unrun, 1);
}
