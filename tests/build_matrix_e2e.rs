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
use std::fmt::Write as _;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Instant;
use tempfile::TempDir;

struct Scenario {
    id: &'static str,
    bead: &'static str,
}

const BUILD_02: Scenario = Scenario {
    id: "E2E-BUILD-02",
    bead: "asupersync-bi2462.197",
};

const BUILD_04: Scenario = Scenario {
    id: "E2E-BUILD-04",
    bead: "asupersync-bi2462.275",
};

const BUILD_05: Scenario = Scenario {
    id: "E2E-BUILD-05",
    bead: "asupersync-bi2462.279",
};

const BUILD_06: Scenario = Scenario {
    id: "E2E-BUILD-06",
    bead: "asupersync-bi2462.170",
};

#[cfg(target_os = "linux")]
const BUILD_07: Scenario = Scenario {
    id: "E2E-BUILD-07",
    bead: "asupersync-bi2462.295",
};

const BUILD_08: Scenario = Scenario {
    id: "E2E-BUILD-08",
    bead: "asupersync-bi2462.295",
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
        let project = Self::empty(scenario, consumer);
        project.write(
            "Cargo.toml",
            &format!(
                "[package]\nname = \"consumer\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n\
                 [workspace]\n\n\
                 [dependencies]\n\
                 asupersync = {{ path = '{}', features = {asupersync_features:?} }}\n\
                 {other_dependencies}\n",
                env!("CARGO_MANIFEST_DIR")
            ),
        );
        project.write("src/main.rs", program);
        project
    }

    /// Only the toolchain that the README names, no manifest.
    fn empty(scenario: Scenario, consumer: &'static str) -> Self {
        let checkout = Path::new(env!("CARGO_MANIFEST_DIR"));
        let folder = folder_outside(checkout);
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

    fn write(&self, file: &str, text: &str) {
        let file = self.folder.path().join(file);
        std::fs::create_dir_all(file.parent().expect("a folder")).expect("the folder");
        std::fs::write(file, text).expect("the file");
    }

    /// Prints the row of a step that began at `started`, with `fields` in it.
    fn row(&self, step: &str, started: Instant, passed: bool, fields: Value) {
        let variable = |name| std::env::var(name).unwrap_or_else(|_| "unknown".to_owned());
        let mut row = json!({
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
            "observed_outcome": if passed { "passed" } else { "failed" },
            "duration_ms": u64::try_from(started.elapsed().as_millis()).ok(),
        });
        if let (Value::Object(row), Value::Object(fields)) = (&mut row, fields) {
            row.extend(fields);
        }
        println!("E2E_ROW {row}");
    }

    fn run(&self, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO"))
            .args(arguments)
            .current_dir(self.folder.path())
            .env("CARGO_TARGET_DIR", self.target.path())
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            // `-D warnings` of the calling lane is not a flag of the user.
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .output()
            .expect("cargo starts")
    }

    /// Whether this toolchain can compile for `system`. `E2E_ADD_TARGETS=1` lets
    /// it add what is missing; nobody else wants a test to change a toolchain.
    fn standard_library(&self, system: &str) -> Result<(), String> {
        let rustc = Path::new(env!("CARGO")).with_file_name("rustc");
        let installed = || -> Result<bool, String> {
            let output = Command::new(&rustc)
                .args(["--print", "target-libdir", "--target", system])
                .current_dir(self.folder.path())
                .output()
                .map_err(|error| format!("{}: {error}", rustc.display()))?;
            let folder = String::from_utf8_lossy(&output.stdout);
            Ok(output.status.success() && Path::new(folder.trim()).is_dir())
        };
        let missing = "its standard library is not installed".to_owned();
        if installed()? {
            return Ok(());
        }
        if std::env::var_os("E2E_ADD_TARGETS").is_none_or(|value| value != "1") {
            return Err(missing);
        }
        let added = Command::new("rustup")
            .args(["target", "add", system])
            .current_dir(self.folder.path())
            .output()
            .map_err(|error| format!("{missing}, and rustup does not start: {error}"))?;
        if installed()? {
            return Ok(());
        }
        let printed = String::from_utf8_lossy(&added.stderr);
        Err(format!("{missing}, and rustup says: {}", printed.trim()))
    }

    /// Runs Cargo in the project, prints the row, and returns what it printed.
    fn cargo(&self, step: &str, arguments: &[&str]) -> String {
        let started = Instant::now();
        let output = self.run(arguments);
        let exit_code = json!({ "exit_code": output.status.code() });
        self.row(step, started, output.status.success(), exit_code);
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

/// For 26 days nobody could build with `mysql`: the default check does not reach
/// the client. The steps of this scenario inside the workspace, `cargo check` of
/// all targets with `mysql`, `mysql,tls` and all features, are the feature lanes
/// of scripts/main_watchdog.py.
#[test]
fn e2e_build_02_a_project_with_mysql_builds_and_reads_its_address() {
    let program = r#"
use asupersync::database::{MySqlConnectOptions, MySqlSslMode};

fn main() {
    let options =
        MySqlConnectOptions::parse("mysql://app@db.example:3307/shop?ssl-mode=required").unwrap();
    assert_eq!(options.ssl_mode, MySqlSslMode::Required);
    println!("{} {} {:?}", options.host, options.port, options.database);
}
"#;
    let printed = Project::new(BUILD_02, "mysql", &["mysql"], "", program)
        .cargo("build and run", &["run", "--quiet"]);
    assert_eq!(printed, "db.example 3307 Some(\"shop\")\n");
}

/// `http3` does not bring `tls`: a program may supply its own QUIC handshake.
/// Together with `tls`, as most builds have it, code that needs both features
/// hides a wrong condition.
#[test]
fn e2e_build_04_http3_builds_without_and_with_tls() {
    let program = r#"
use asupersync::http::h3::{
    H3PseudoHeaders, H3QpackMode, H3RequestHead, NativeH3Session,
    qpack_decode_request_field_section_with_settings, qpack_encode_request_field_section,
};

fn main() {
    let text = |text: &str| Some(text.to_owned());
    let pseudo = H3PseudoHeaders {
        method: text("GET"),
        scheme: text("https"),
        authority: text("example.com"),
        path: text("/"),
        ..H3PseudoHeaders::default()
    };
    let head = H3RequestHead::new(pseudo, Vec::new()).unwrap();
    let wire = qpack_encode_request_field_section(&head).unwrap();
    let mode = H3QpackMode::StaticOnly;
    let read = qpack_decode_request_field_section_with_settings(&wire, mode, None, None, false);
    assert_eq!(read.unwrap(), head);
    let _session = NativeH3Session::client();
    println!("request head of {} bytes", wire.len());
}
"#;
    let run = |consumer, features: &[&str]| {
        Project::new(BUILD_04, consumer, features, "", program)
            .cargo("build and run", &["run", "--quiet"])
    };
    let alone = run("http3", &["http3"]);
    assert!(alone.starts_with("request head of "), "{alone}");
    assert_eq!(run("http3 and tls", &["http3", "tls"]), alone);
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

/// What `cargo publish` would upload, all packages of the workspace at once:
/// crates.io may have older ones under the same version. A package can lack a
/// file that the checkout has, and `cargo publish --dry-run` does not notice it
/// behind a feature (asupersync-b1dgjj). The rows have the real sizes;
/// scripts/check_crate_package.py judges the size, without a build.
#[test]
fn e2e_build_06_the_unpacked_packages_build_outside_the_checkout() {
    let project = Project::empty(BUILD_06, "unpacked packages");
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let mut package = vec!["package", "--manifest-path", manifest, "--workspace"];
    package.extend([
        "--exclude",
        "drop_unwrap_finder",
        "--no-verify",
        "--allow-dirty",
    ]);
    project.cargo("package", &package);

    let started = Instant::now();
    let packages = project.folder.path().join("packages");
    std::fs::create_dir(&packages).expect("a folder for the packages");
    let mut sizes = Map::new();
    let mut patches = String::new();
    let mut version = String::new();
    let mut with_features = Vec::new();
    for file in std::fs::read_dir(project.target.path().join("package")).expect("the packages") {
        let file = file.expect("a package").path();
        if file
            .extension()
            .is_none_or(|extension| extension != "crate")
        {
            continue;
        }
        let unpacked = Command::new("tar")
            .arg("-xzf")
            .arg(&file)
            .arg("-C")
            .arg(&packages)
            .status()
            .expect("tar starts");
        assert!(unpacked.success(), "{}: {unpacked}", file.display());
        let folder = packages.join(file.file_stem().expect("NAME-VERSION"));
        let text = std::fs::read_to_string(folder.join("Cargo.toml")).expect("its manifest");
        let manifest: toml::Value = toml::from_str(&text).expect("Cargo writes a valid manifest");
        let name = manifest["package"]["name"].as_str().expect("its name");
        writeln!(patches, "{name} = {{ path = '{}' }}", folder.display()).expect("a String");
        if name == "asupersync" {
            manifest["package"]["version"]
                .as_str()
                .expect("its version")
                .clone_into(&mut version);
        }
        if manifest.get("features").is_some() {
            with_features.push(name.to_owned());
        }
        let bytes = std::fs::metadata(&file).expect("its size").len();
        sizes.insert(name.to_owned(), bytes.into());
    }
    assert_eq!(sizes.len(), 10, "{sizes:?}");
    project.row("unpack", started, true, json!({ "bytes": sizes }));

    project.write(
        "Cargo.toml",
        &format!(
            "[workspace]\nmembers = [\"packages/*\", \"consumer\"]\nresolver = \"3\"\n\n\
             [patch.crates-io]\n{patches}"
        ),
    );
    project.write(
        "consumer/Cargo.toml",
        &format!(
            "[package]\nname = \"consumer\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n\
             [dependencies]\nasupersync = \"={version}\"\n"
        ),
    );
    let level_0 = include_str!("../examples/onramp_level0.rs");
    project.write("consumer/src/main.rs", level_0);

    let check = ["check", "-p", "asupersync"];
    project.cargo("check, default features", &check);
    let bare = [&check[..], &["--no-default-features"]].concat();
    project.cargo("check, no default features", &bare);
    let tls = [&check[..], &["--features", "tls"]].concat();
    project.cargo("check, tls", &tls);
    let printed = project.cargo(
        "build and run level 0",
        &["run", "-p", "consumer", "--quiet"],
    );
    assert_eq!(printed, "hello from asupersync\n");
    for name in &with_features {
        let everything = ["check", "-p", name.as_str(), "--all-features"];
        project.cargo(&format!("check, all features of {name}"), &everything);
    }

    // What a user gets while crates.io has older support crates. The release
    // publishes them first, so either result is right here.
    let user = Project::empty(BUILD_06, "published support crates");
    let unpacked = packages.join(format!("asupersync-{version}"));
    user.write(
        "Cargo.toml",
        &format!(
            "[package]\nname = \"consumer\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n\
             [workspace]\n\n[dependencies]\nasupersync = {{ path = '{}' }}\n",
            unpacked.display()
        ),
    );
    user.write("src/main.rs", level_0);
    let started = Instant::now();
    let builds = user.run(&["check"]).status.success();
    let fields = json!({ "logged_only": true, "builds": builds });
    user.row("check without the patch", started, true, fields);
}

/// The program of tests/fixtures/audit102-host-supplied-consumer: it takes
/// asupersync without its default features and brings threads, clock and I/O.
fn host_supplied_consumer(scenario: Scenario) -> Project {
    let manifest = include_str!("fixtures/audit102-host-supplied-consumer/Cargo.toml");
    let path = "path = \"../../..\"";
    assert!(manifest.contains(path), "{manifest}");
    let project = Project::empty(scenario, "audit102-host-supplied-consumer");
    project.write(
        "Cargo.toml",
        &manifest.replace(path, &format!("path = '{}'", env!("CARGO_MANIFEST_DIR"))),
    );
    project.write(
        "src/main.rs",
        include_str!("fixtures/audit102-host-supplied-consumer/src/main.rs"),
    );
    project
}

/// Only Linux tells a program how many threads it has.
#[cfg(target_os = "linux")]
#[test]
fn e2e_build_07_a_host_supplied_program_has_one_thread_and_no_platform_crates() {
    let project = host_supplied_consumer(BUILD_07);
    let found = |step: &str, system: &str, more: &[&str]| -> Vec<&'static str> {
        let mut tree = vec!["tree", "--target", system];
        tree.extend(["-e", "normal", "--prefix", "none", "--format", "{p}"]);
        tree.extend(more);
        let printed = project.cargo(step, &tree);
        assert!(printed.contains("asupersync v"), "{system}: {printed}");
        let names: Vec<_> = printed.lines().map(|line| line.split(' ').next()).collect();
        ["libc", "polling", "socket2", "windows-sys"]
            .into_iter()
            .filter(|name| names.contains(&Some(name)))
            .collect()
    };
    for system in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
        let none = found(&format!("dependencies, {system}"), system, &[]);
        assert!(none.is_empty(), "{system}: {none:?}");
        // The same question about a build that has to answer it with yes.
        let native = ["--features", "asupersync/native-runtime"];
        let some = found(&format!("control: native, {system}"), system, &native);
        assert_eq!(some, ["libc", "polling", "socket2"], "{system}");
    }

    let printed = project.cargo("build and run", &["run", "--quiet"]);
    assert!(
        printed.starts_with("HOST_SUPPLIED_OK threads=1 "),
        "{printed}"
    );
}

/// `cargo check` needs no linker, so one machine can check for all of them. It
/// shows that the crate compiles there, not that it runs. A system whose
/// standard library is missing here was not checked, which is not a pass.
#[test]
fn e2e_build_08_a_build_without_default_features_checks_for_every_system() {
    let project = host_supplied_consumer(BUILD_08);
    let mut open = Vec::new();
    for system in [
        "x86_64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "x86_64-unknown-freebsd",
        "x86_64-pc-windows-gnu",
    ] {
        let step = format!("check, {system}");
        let started = Instant::now();
        if let Err(reason) = project.standard_library(system) {
            let fields = json!({
                "target": system,
                "observed_outcome": "not_run",
                "reason": reason,
                "waits_for": format!("rustup target add {system}"),
            });
            project.row(&step, started, false, fields);
            open.push(format!("{system}: not run, {reason}"));
            continue;
        }
        let output = project.run(&["check", "--color", "never", "--target", system]);
        let printed = String::from_utf8_lossy(&output.stderr);
        // Without the line that Cargo adds for the crate as a whole.
        let errors: Vec<&str> = printed
            .lines()
            .filter(|line| line.starts_with("error") && !line.contains("could not compile"))
            .collect();
        let fields = json!({
            "target": system,
            "features": ["host-supplied-runtime"],
            "exit_code": output.status.code(),
            "errors": errors.len(),
            "error": errors.first(),
        });
        project.row(&step, started, output.status.success(), fields);
        if !output.status.success() {
            open.push(format!("{system}: {}\n{printed}", output.status));
        }
    }
    assert!(open.is_empty(), "{}", open.join("\n"));
}
