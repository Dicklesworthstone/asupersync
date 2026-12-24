//! Outside projects that build against this checkout, as a user's project does.
//!
//! Inside the workspace the lock file hides version conflicts and
//! dev-dependencies switch extra features on. Each project here is written to a
//! temporary folder of its own and starts without a lock file, so it needs the
//! registry.
//!
//! Each scenario prints rows behind `E2E_ROW `, one JSON object per step.
//! Suite: asupersync-bi2462.294.5. Its other scenarios join this file together
//! with the repairs that they prove.

#![cfg(not(target_arch = "wasm32"))]

use serde_json::{Map, Value, json};
use std::path::Path;
use std::process::Command;
use std::time::Instant;
use tempfile::TempDir;

struct Scenario {
    id: &'static str,
    bead: &'static str,
}

const BUILD_05: Scenario = Scenario {
    id: "E2E-BUILD-05",
    bead: "asupersync-bi2462.279",
};

struct Project {
    scenario: Scenario,
    consumer: &'static str,
    folder: TempDir,
    target: TempDir,
}

/// A new folder outside the checkout: inside it Cargo would use its
/// configuration. A remote builder may keep its temporary folder in there.
fn folder_outside(checkout: &Path) -> TempDir {
    let checkout = checkout.canonicalize().expect("the checkout");
    let around = checkout.parent().expect("a folder around the checkout");
    [std::env::temp_dir(), around.to_path_buf()]
        .iter()
        .filter_map(|place| place.canonicalize().ok())
        .filter(|place| !place.starts_with(&checkout))
        .find_map(|place| tempfile::tempdir_in(place).ok())
        .expect("a writable folder outside the checkout")
}

impl Project {
    fn new(
        scenario: Scenario,
        consumer: &'static str,
        asupersync_features: &[&str],
        other_dependencies: &str,
        program: &str,
    ) -> Self {
        let checkout = Path::new(env!("CARGO_MANIFEST_DIR"));
        let folder = folder_outside(checkout);
        let manifest = format!(
            "[package]\nname = \"consumer\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n\
             [workspace]\n\n\
             [dependencies]\n\
             asupersync = {{ path = '{}', features = {asupersync_features:?} }}\n\
             {other_dependencies}\n",
            checkout.display()
        );
        let source = folder.path().join("src");
        std::fs::create_dir(&source).expect("the source folder");
        std::fs::write(folder.path().join("Cargo.toml"), manifest).expect("the manifest");
        std::fs::write(source.join("main.rs"), program).expect("the program");
        std::fs::copy(
            checkout.join("rust-toolchain.toml"),
            folder.path().join("rust-toolchain.toml"),
        )
        .expect("the toolchain that the README names");
        Self {
            scenario,
            consumer,
            folder,
            // Next to the other build output, where there is room for one.
            target: tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a build folder"),
        }
    }

    /// Runs Cargo in the project, prints the row, and returns what it printed.
    fn cargo(&self, step: &str, arguments: &[&str]) -> String {
        let started = Instant::now();
        let output = Command::new(env!("CARGO"))
            .args(arguments)
            .current_dir(self.folder.path())
            .env("CARGO_TARGET_DIR", self.target.path())
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            // `-D warnings` of the calling lane is not a flag of the user.
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .output()
            .expect("cargo starts");
        let variable = |name| std::env::var(name).unwrap_or_else(|_| "unknown".to_owned());
        println!(
            "E2E_ROW {}",
            json!({
                "schema_version": 1,
                "bead_id": self.scenario.bead,
                "scenario_id": self.scenario.id,
                "step": step,
                "commit": variable("E2E_COMMIT"),
                "consumer": self.consumer,
                "target": format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
                "toolchain": variable("RUSTUP_TOOLCHAIN"),
                "resolved_versions": self.resolved_versions(),
                "expected_outcome": "passed",
                "observed_outcome": if output.status.success() { "passed" } else { "failed" },
                "exit_code": output.status.code(),
                "duration_ms": u64::try_from(started.elapsed().as_millis()).ok(),
            })
        );
        assert!(
            output.status.success(),
            "{} `cargo {}`: {}\n{}",
            self.consumer,
            arguments.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("the program prints text")
    }

    fn resolved_versions(&self) -> Value {
        let Ok(lock) = std::fs::read_to_string(self.folder.path().join("Cargo.lock")) else {
            return Value::Null;
        };
        let lock: toml::Value = toml::from_str(&lock).expect("Cargo writes a valid lock file");
        let packages = lock["package"].as_array().expect("locked packages");
        let mut versions = Map::new();
        for package in packages {
            let name = package["name"].as_str().expect("a package name");
            if name == "asupersync" || name.starts_with("regex") {
                let version = package["version"].as_str().expect("a package version");
                versions.insert(name.to_owned(), version.into());
            }
        }
        Value::Object(versions)
    }
}

/// Cargo takes one 0.8.x of `regex-syntax` per build. An exact version of it in
/// our manifest therefore shut out every project whose crates need the current
/// `regex`. The first project differs only in the feature: when it does not
/// resolve either, the registry is the problem and not our manifest.
#[test]
fn e2e_build_05_metrics_resolves_and_redacts_beside_the_current_regex() {
    let current_regex = "regex = \"1.13.2\"";
    let program = r#"
use asupersync::observability::otel::PrivacyConfig;

fn main() {
    assert!(regex::Regex::new("^[a-z]+$").unwrap().is_match("current"));
    let privacy = PrivacyConfig::new().with_auto_pii_detection();
    println!("{}", privacy.redact_pii("note", "write to ada@example.com"));
    println!("{}", privacy.redact_pii("note", "nothing personal"));
}
"#;
    Project::new(BUILD_05, "regex-only", &[], current_regex, program)
        .cargo("control: resolve without metrics", &["generate-lockfile"]);

    let project = Project::new(
        BUILD_05,
        "regex-and-metrics",
        &["metrics"],
        current_regex,
        program,
    );
    project.cargo("resolve", &["generate-lockfile"]);
    let printed = project.cargo("build and run", &["run", "--locked", "--quiet"]);
    assert_eq!(printed, "[EMAIL_REDACTED]\nnothing personal\n");
}
