//! FrankenOS UCR-05 (`asupersync#96`) integration verification:
//! - Proves `atp-cli` moved off `tls` onto `tls-core` and `src/bin/atp.rs` has
//!   zero direct `rustls::crypto::ring` selection.
//! - Inspects the resolved Cargo dependency graph (`--target all -e normal,build`)
//!   for every native `tls-core` / ATP feature slice alone and in the combined G2
//!   multi-consumer fixture workspace, proving zero `ring` edges.
//! - Exercises deliberate `ring` reintroduction as a failing negative control
//!   and asserts the exact inverted dependency path is reported.
//! - When compiled with `--no-default-features --features atp-cli` (no `tls-ring`),
//!   exercises the real `ring`-free `atp` binary: startup (`--help`), transfer
//!   planning (`send --dry-run`), and actionable fail-closed missing-provider
//!   errors on both `send --transport quic` and `recv --transport quic`.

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
fn ucr05_source_audit_confirms_atp_cli_uses_tls_core_and_no_direct_ring() {
    let manifest =
        std::fs::read_to_string(repo_root().join("Cargo.toml")).expect("read root Cargo.toml");
    assert!(
        manifest.contains(
            "atp-cli = [\"full-runtime\", \"dep:clap\", \"tls-core\", \"dep:rustls-native-certs\"]"
        ),
        "atp-cli must depend on tls-core rather than tls"
    );
    assert!(
        !manifest.contains(
            "atp-cli = [\"full-runtime\", \"dep:clap\", \"tls\", \"dep:rustls-native-certs\"]"
        ),
        "atp-cli must not re-enable tls/ring"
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
        "atp-cli",
        "atp-local",
        "atpd-daemon",
        "tls-core,service-protocols,native-runtime,proc-macros",
        "atp-cli,atp-local,atpd-daemon,quic,http3,service-protocols,native-runtime,proc-macros",
    ];
    for feat in admitted_profiles {
        assert_graph_ring_free(&manifest, Some("asupersync"), true, Some(feat), true)
            .unwrap_or_else(|err| panic!("admitted profile `{feat}` pulled ring:\n{err}"));
    }

    // Deliberate failing control: enabling `tls` (or `tls-ring`) alongside `atp-cli`
    // MUST be detected and surface the exact inverted dependency path through `rustls`.
    let detected = assert_graph_ring_free(
        &manifest,
        Some("asupersync"),
        true,
        Some("atp-cli,tls"),
        true,
    )
    .expect_err("deliberate ring reintroduction via `atp-cli,tls` must be detected");
    assert!(
        detected.contains("ring v")
            && detected.contains("rustls v")
            && detected.contains("asupersync v"),
        "expected full inverted path for ring reintroduction, got:\n{detected}"
    );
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

#[cfg(all(feature = "atp-cli", not(feature = "tls-ring")))]
#[test]
fn ucr05_ring_free_atp_cli_startup_dry_run_and_missing_provider_error() {
    let atp_bin = env!("CARGO_BIN_EXE_atp");

    // 1. CLI startup (`--help`) succeeds cleanly without `ring`.
    let help = Command::new(atp_bin)
        .arg("--help")
        .output()
        .expect("run atp --help");
    assert!(
        help.status.success(),
        "ring-free atp --help failed: {}",
        String::from_utf8_lossy(&help.stderr)
    );

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let scratch = std::env::temp_dir().join(format!(
        "asupersync_ucr05_atp_cli_{}_{nanos}",
        std::process::id()
    ));
    let src_dir = scratch.join("src");
    let dst_dir = scratch.join("dst");
    let tls_dir = scratch.join("tls");
    std::fs::create_dir_all(&src_dir).expect("create src dir");
    std::fs::create_dir_all(&dst_dir).expect("create dst dir");
    std::fs::create_dir_all(&tls_dir).expect("create tls dir");

    let payload = src_dir.join("hello.txt");
    std::fs::write(&payload, b"ucr05-ring-free-atp-cli-test").expect("write payload");

    // 2. Non-TLS dry-run planning succeeds cleanly without `ring`.
    let dry = Command::new(atp_bin)
        .args(["send", "--dry-run"])
        .arg(&src_dir)
        .arg("127.0.0.1:0")
        .output()
        .expect("run atp send --dry-run");
    assert!(
        dry.status.success(),
        "ring-free atp send --dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(
        dry_stdout.contains("\"file_count\":1") && dry_stdout.contains("hello.txt"),
        "unexpected dry-run JSON output: {dry_stdout}"
    );

    // Write valid Ed25519 CA/leaf/key PEMs so parsing succeeds and we specifically
    // reach the crypto provider resolution gate on both send and recv.
    let ca_pem = include_str!("fixtures/tls/server.crt");
    let leaf_pem = include_str!("fixtures/tls/server.crt");
    let key_pem = include_str!("fixtures/tls/server.key");
    let ca_path = tls_dir.join("ca.pem");
    let cert_path = tls_dir.join("leaf.pem");
    let key_path = tls_dir.join("leaf.key");
    std::fs::write(&ca_path, ca_pem).expect("write ca.pem");
    std::fs::write(&cert_path, leaf_pem).expect("write leaf.pem");
    std::fs::write(&key_path, key_pem).expect("write leaf.key");

    // 3. `atp send --transport quic` fails closed with an actionable missing-provider error.
    let send_quic = Command::new(atp_bin)
        .arg("send")
        .arg(&payload)
        .arg("127.0.0.1:1")
        .args(["--transport", "quic", "--server-name", "localhost", "--ca"])
        .arg(&ca_path)
        .output()
        .expect("run atp send --transport quic");
    assert!(
        !send_quic.status.success(),
        "ring-free atp send --transport quic must fail without a crypto provider"
    );
    let send_stderr = String::from_utf8_lossy(&send_quic.stderr);
    assert!(
        send_stderr.contains("--features atp-cli,tls-ring")
            && send_stderr.contains("CryptoProvider")
            && !send_stderr.contains("panicked at"),
        "expected actionable non-panicking missing-provider error on send, got:\n{send_stderr}"
    );

    // 4. `atp recv --transport quic` fails closed with an actionable missing-provider error.
    let recv_quic = Command::new(atp_bin)
        .arg("recv")
        .arg(&dst_dir)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--transport",
            "quic",
            "--once",
            "--server-cert",
        ])
        .arg(&cert_path)
        .arg("--server-key")
        .arg(&key_path)
        .output()
        .expect("run atp recv --transport quic");
    assert!(
        !recv_quic.status.success(),
        "ring-free atp recv --transport quic must fail without a crypto provider"
    );
    let recv_stderr = String::from_utf8_lossy(&recv_quic.stderr);
    assert!(
        recv_stderr.contains("--features atp-cli,tls-ring")
            && recv_stderr.contains("CryptoProvider")
            && !recv_stderr.contains("panicked at"),
        "expected actionable non-panicking missing-provider error on recv, got:\n{recv_stderr}"
    );
}
