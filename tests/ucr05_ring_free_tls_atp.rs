//! FrankenOS UCR-05 (`asupersync#96`) integration verification:
//! - Proves that `atp-cli-core` rests on `tls-core` and that `src/bin/atp.rs` has
//!   zero direct `rustls::crypto::ring` selection.
//! - Inspects the resolved Cargo dependency graph (`--target all -e normal,build`)
//!   for every native `tls-core` / ATP feature slice alone and in the combined G2
//!   multi-consumer fixture workspace, proving zero `ring` edges.
//! - Exercises deliberate `ring` reintroduction as a failing negative control
//!   and asserts the exact inverted dependency path is reported.
//! - Proves the other half of the split: `atp-cli`, which builds the `atp`
//!   binary, links a provider. Nobody can hand one to a finished binary, so
//!   without it every QUIC route of the documented build fails
//!   (br-asupersync-bi2462.173).
//!
//! The errors of a graph without any provider are asserted where such a graph
//! is really built: in the consumer crates of the fixture workspace.

#![forbid(unsafe_code)]
#![allow(missing_docs)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fixture_root() -> PathBuf {
    repo_root().join("tests/fixtures/ucr05-tls-core-consumer")
}

fn cargo_bin() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string())
}

/// Inspect a resolved Cargo dependency graph (`--target all -e normal,build`)
/// for any occurrence of the `ring` crate. Returns `Ok(())` when `ring` is
/// absent, or `Err(inverted_path)` containing the exact dependency path.
fn assert_graph_ring_free(
    manifest_path: &Path,
    package: Option<&str>,
    no_default_features: bool,
    features: Option<&str>,
    locked: bool,
) -> Result<(), String> {
    let mut cmd = Command::new(cargo_bin());
    cmd.arg("tree");
    if locked {
        cmd.arg("--locked");
    }
    cmd.arg("--manifest-path").arg(manifest_path);
    if let Some(pkg) = package {
        cmd.arg("-p").arg(pkg);
    }
    if no_default_features {
        cmd.arg("--no-default-features");
    }
    if let Some(feat) = features.filter(|f| !f.is_empty()) {
        cmd.arg("--features").arg(feat);
    }
    cmd.args(["--target", "all", "-e", "normal,build", "-i", "ring"]);

    let output = cmd.output().map_err(|e| format!("spawn cargo tree: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    // When `ring` is absent from the workspace lockfile or excluded by features,
    // `cargo tree -i ring` either prints nothing ("warning: nothing to print.")
    // or exits nonzero with "did not match any packages".
    let has_ring = stdout
        .lines()
        .any(|line| line.trim_start().starts_with("ring v"));
    if has_ring {
        return Err(format!(
            "unexpected `ring` dependency path detected:\n{stdout}"
        ));
    }
    if !output.status.success() && !stderr.contains("did not match any packages") {
        return Err(format!(
            "cargo tree failed unexpectedly (status={}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        ));
    }
    Ok(())
}

#[test]
fn ucr05_source_audit_confirms_atp_cli_core_uses_tls_core_and_no_direct_ring() {
    let manifest =
        std::fs::read_to_string(repo_root().join("Cargo.toml")).expect("read root Cargo.toml");
    assert!(
        manifest.contains(
            "atp-cli-core = [\"full-runtime\", \"dep:clap\", \"tls-core\", \"dep:rustls-native-certs\"]"
        ),
        "atp-cli-core must depend on tls-core rather than tls"
    );
    assert!(
        manifest.contains(
            "name = \"atp\"\npath = \"src/bin/atp.rs\"\nrequired-features = [\"atp-cli\"]"
        ),
        "the atp binary must require the feature that links a provider"
    );

    let atp_bin =
        std::fs::read_to_string(repo_root().join("src/bin/atp.rs")).expect("read src/bin/atp.rs");
    assert!(
        !atp_bin.contains("rustls::crypto::ring"),
        "src/bin/atp.rs must not reference rustls::crypto::ring directly"
    );
    assert!(
        atp_bin.contains("asupersync::tls::resolve_crypto_provider"),
        "src/bin/atp.rs must resolve the crypto provider via asupersync::tls::resolve_crypto_provider"
    );
}

#[test]
fn ucr05_root_admitted_features_resolve_zero_ring_and_detect_reintroduction() {
    let manifest = repo_root().join("Cargo.toml");
    let admitted_profiles = [
        "tls-core",
        "tls-core,quic",
        "tls-core,http3",
        "atp-cli-core",
        "atp-cli-core,cli",
        "atpd-daemon",
        "tls-core,service-protocols,native-runtime,proc-macros",
        "atp-cli-core,cli,atpd-daemon,quic,http3,service-protocols,native-runtime,proc-macros",
    ];
    for feat in admitted_profiles {
        assert_graph_ring_free(&manifest, Some("asupersync"), true, Some(feat), true)
            .unwrap_or_else(|err| panic!("admitted profile `{feat}` pulled ring:\n{err}"));
    }

    // Deliberate failing control: enabling `tls` (or `tls-ring`) alongside
    // `atp-cli-core` MUST be detected and surface the exact inverted dependency
    // path through `rustls`.
    let detected = assert_graph_ring_free(
        &manifest,
        Some("asupersync"),
        true,
        Some("atp-cli-core,tls"),
        true,
    )
    .expect_err("deliberate ring reintroduction via `atp-cli-core,tls` must be detected");
    assert!(
        detected.contains("ring v")
            && detected.contains("rustls v")
            && detected.contains("asupersync v"),
        "expected full inverted path for ring reintroduction, got:\n{detected}"
    );
}

/// The features that build the `atp` binary have to link a provider on their
/// own: the documented command is `cargo build --bin atp --features atp-cli`.
#[test]
fn features_of_the_atp_binary_link_a_crypto_provider() {
    let manifest = repo_root().join("Cargo.toml");
    for feat in ["atp-cli", "atp-local"] {
        let path = assert_graph_ring_free(&manifest, Some("asupersync"), true, Some(feat), true)
            .expect_err("an `atp` binary without a crypto provider cannot use QUIC");
        assert!(
            path.contains("ring v") && path.contains("rustls v"),
            "`{feat}` must link the provider through rustls, got:\n{path}"
        );
    }
}

#[test]
fn ucr05_standalone_consumers_alone_and_combined_g2_resolve_zero_ring() {
    let fixture = fixture_root();
    let manifest = fixture.join("Cargo.toml");
    let lock_path = fixture.join("Cargo.lock");
    assert!(
        lock_path.exists(),
        "standalone consumer fixture must commit a locked ring-free Cargo.lock at {}",
        lock_path.display()
    );

    // Resolve each native `tls-core` consumer alone AND in the combined G2 graph.
    for member in [
        "ucr05-net-tls-consumer",
        "ucr05-atp-cli-consumer",
        "ucr05-g2-combined-consumer",
    ] {
        assert_graph_ring_free(&manifest, Some(member), false, None, true)
            .unwrap_or_else(|err| panic!("standalone consumer `{member}` pulled ring:\n{err}"));
    }

    // Deliberate failing control on the combined G2 consumer graph: reintroducing
    // `asupersync/tls` MUST be detected and surface the exact inverted path.
    let combined_detected = assert_graph_ring_free(
        &manifest,
        Some("ucr05-g2-combined-consumer"),
        false,
        Some("deliberate-ring-reintroduction"),
        true,
    )
    .expect_err("deliberate ring reintroduction in combined G2 consumer must be detected");
    assert!(
        combined_detected.contains("ring v")
            && combined_detected.contains("rustls v")
            && combined_detected.contains("asupersync v")
            && combined_detected.contains("ucr05-g2-combined-consumer v"),
        "expected full inverted path for combined G2 ring reintroduction, got:\n{combined_detected}"
    );
}
