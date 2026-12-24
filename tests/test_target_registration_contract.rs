//! Feature-gated integration tests are registered with their features
//! (asupersync-bi2462.87).
//!
//! A top-level `tests/*.rs` file whose crate-level `#![cfg(...)]` needs a
//! non-default feature compiles to an empty crate under default features, and
//! `cargo test` reports it as passing. A `[[test]]` entry with
//! `required-features` makes cargo skip it explicitly and refuse
//! `--test <name>` without the features. The cfg reading is the main
//! watchdog's (`scripts/main_watchdog.py registration`), so the repository has
//! one evaluator of these gates.
//!
//! The same report lists public modules that no production code uses. A new one
//! says so in its documentation (asupersync-bi2462.150.4). It also lists
//! public modules that no document names; that list only shrinks
//! (asupersync-bi2462.282).

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

/// The report on this repository. Reading every source file takes seconds, so the tests share it.
static REPOSITORY: LazyLock<Value> =
    LazyLock::new(|| census(Path::new(env!("CARGO_MANIFEST_DIR"))));

fn census(root: &Path) -> Value {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = Command::new("python3")
        .arg(manifest_dir.join("scripts/main_watchdog.py"))
        .arg("registration")
        .arg("--root")
        .arg(root)
        .output()
        .expect("python3 runs the watchdog registration census");
    assert!(
        output.status.success(),
        "registration census failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("registration census prints JSON")
}

#[test]
fn every_feature_gated_integration_test_is_registered_with_its_features() {
    let report = &*REPOSITORY;
    assert_eq!(
        report["unregistered"],
        json!([]),
        "register each file in Cargo.toml with `required-features`: {report:#}"
    );
    assert_eq!(
        report["missing_features"],
        json!([]),
        "a registered entry lacks a feature its gate needs, so default builds compile it empty: {report:#}"
    );
    assert_eq!(
        report["binary_not_built"],
        json!([]),
        "a test starts a binary its features do not build, so it fails or runs an old build: {report:#}"
    );
}

#[test]
fn every_new_public_module_is_used_or_says_that_it_is_not() {
    let report = &*REPOSITORY;
    let modules = &report["unused_modules"];
    println!("unused public modules: {modules:#}");
    assert_eq!(
        modules["unlabelled"],
        json!([]),
        "connect the module, or begin its documentation with `//! Experimental:` and name its bead there. \
         If only callers of the library are meant to use it, add it to UNUSED_PUBLIC_MODULES in \
         scripts/main_watchdog.py"
    );
}

#[test]
fn every_new_public_module_is_in_a_document_or_experimental() {
    let report = &*REPOSITORY;
    let modules = &report["undocumented_modules"];
    println!("undocumented public modules: {modules:#}");
    assert_eq!(
        modules["new"],
        json!([]),
        "say in README.md or docs/ when to use the module, and name it there by path. If it is not \
         ready for users, begin its documentation with `//! Experimental:` and name its bead there"
    );
}

fn planted_root() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "asupersync-registration-census-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(root.join("tests")).expect("create planted tests directory");
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"planted\"\nversion = \"0.0.0\"\n\n\
         [features]\ndefault = [\"base\"]\nbase = [\"implied\"]\nimplied = []\ntls = []\nextra = []\n\n\
         [[bin]]\nname = \"tool\"\npath = \"tool.rs\"\nrequired-features = [\"tls\"]\n\n\
         [[test]]\nname = \"starts_built\"\npath = \"tests/starts_built.rs\"\nrequired-features = [\"tls\"]\n\n\
         [[test]]\nname = \"under\"\npath = \"tests/under.rs\"\nrequired-features = [\"tls\"]\n\n\
         [[test]]\nname = \"complete\"\npath = \"tests/complete.rs\"\nrequired-features = [\"tls\", \"extra\"]\n",
    )
    .expect("write planted manifest");
    for (name, source) in [
        ("plain.rs", "// no crate cfg\n"),
        ("default_only.rs", "#![cfg(feature = \"base\")]\n"),
        // On by default through `base`, which `default` alone does not say.
        ("implied_default.rs", "#![cfg(feature = \"implied\")]\n"),
        (
            "starts_built.rs",
            "const TOOL: &str = env!(\"CARGO_BIN_EXE_tool\");\n",
        ),
        (
            "starts_missing.rs",
            "const TOOL: &str = env!(\"CARGO_BIN_EXE_tool\");\n",
        ),
        ("planted.rs", "#![cfg(feature = \"tls\")]\n"),
        (
            "under.rs",
            "#![cfg(all(feature = \"tls\", feature = \"extra\"))]\n",
        ),
        (
            "complete.rs",
            "#![cfg(all(feature = \"tls\", feature = \"extra\"))]\n",
        ),
        (
            "either.rs",
            "#![cfg(any(feature = \"tls\", feature = \"extra\"))]\n",
        ),
    ] {
        std::fs::write(root.join("tests").join(name), source).expect("write planted test file");
    }
    root
}

/// Negative control: an unregistered gated file and an entry missing one of
/// its features are both reported. A default-only gate and a complete entry
/// are not, and an `any(...)` gate is exempt rather than silently accepted.
/// A test that starts a binary its features do not build is reported too
/// (asupersync-bi2462.184).
#[test]
fn the_census_reports_an_unregistered_and_an_underregistered_file() {
    let report = census(&planted_root());
    assert_eq!(
        report["unregistered"],
        json!([{"path": "tests/planted.rs", "features": ["tls"]}]),
        "{report:#}"
    );
    assert_eq!(
        report["missing_features"],
        json!([{"path": "tests/under.rs", "features": ["extra"]}]),
        "{report:#}"
    );
    assert_eq!(
        report["exempt"],
        json!([{"path": "tests/either.rs", "reason": "alternative feature sets (any): not expressible"}]),
        "{report:#}"
    );
    assert_eq!(
        report["binary_not_built"],
        json!([{"path": "tests/starts_missing.rs", "binary": "tool", "features": ["tls"]}]),
        "{report:#}"
    );
}

/// Negative control: a comment, a string, a re-export, a test, an `#[allow]` and a module that is
/// itself experimental are no use. A label counts only with a bead.
#[test]
fn the_census_reports_public_modules_that_nothing_uses() {
    let root = std::env::temp_dir().join(format!(
        "asupersync-unused-module-census-{}",
        std::process::id()
    ));
    for folder in ["src", "tests"] {
        std::fs::create_dir_all(root.join(folder)).expect("create planted directory");
    }
    for (name, source) in [
        (
            "Cargo.toml",
            "[package]\nname = \"planted\"\nversion = \"0.0.0\"\n",
        ),
        (
            "src/lib.rs",
            "pub mod by_name;\npub mod by_path;\npub mod helper;\npub mod lonely;\npub mod marked;\n\
             pub mod no_bead;\nmod user;\npub use lonely::Lonely;\n#[cfg(test)]\nmod checks;\n",
        ),
        ("src/by_name.rs", "pub struct ByName;\n"),
        ("src/by_path.rs", "pub fn run() {}\n"),
        ("src/helper.rs", "pub struct Helper;\n"),
        ("src/lonely.rs", "#[allow(dead_code)]\npub struct Lonely;\n"),
        (
            "src/marked.rs",
            "//! Experimental: not used by the runtime. Open defects: `asupersync-ab12.3`.\n\
             use crate::helper::Helper;\npub struct Marked(Helper);\n",
        ),
        (
            "src/no_bead.rs",
            "//! Experimental: not used by the runtime.\npub struct NoBead;\n",
        ),
        (
            "src/user.rs",
            "// crate::lonely::Lonely\nconst TEXT: &str = \"crate::lonely::Lonely\";\n\
             fn run(_: ByName) { crate::by_path::run(); }\n\
             #[cfg(test)]\nmod tests {\n    use crate::lonely::Lonely;\n}\n",
        ),
        ("src/checks.rs", "use crate::lonely::Lonely;\n"),
        ("tests/outside.rs", "use planted::lonely::Lonely;\n"),
    ] {
        std::fs::write(root.join(name), source).expect("write planted file");
    }
    assert_eq!(
        census(&root)["unused_modules"]["unlabelled"],
        json!([
            {"module": "helper", "path": "src/helper.rs"},
            {"module": "lonely", "path": "src/lonely.rs"},
            {"module": "no_bead", "path": "src/no_bead.rs"},
        ])
    );
}

/// Negative control: a document that names a module, or the module around it, is enough. A
/// top-level name says nothing about the modules below it, and a label counts only with a bead.
#[test]
fn the_census_reports_public_modules_that_no_document_names() {
    let root = std::env::temp_dir().join(format!(
        "asupersync-undocumented-module-census-{}",
        std::process::id()
    ));
    for folder in ["src/top/guided", "docs/deep"] {
        std::fs::create_dir_all(root.join(folder)).expect("create planted directory");
    }
    for (name, source) in [
        (
            "Cargo.toml",
            "[package]\nname = \"planted\"\nversion = \"0.0.0\"\n",
        ),
        (
            "src/lib.rs",
            "pub mod by_file;\npub mod by_item;\npub mod marked;\npub mod no_bead;\nmod private;\n\
             pub mod silent;\npub mod top;\n",
        ),
        ("src/by_file.rs", ""),
        ("src/by_item.rs", ""),
        (
            "src/marked.rs",
            "//! Experimental: open defects in `asupersync-ab12.3`.\n",
        ),
        ("src/no_bead.rs", "//! Experimental: not ready.\n"),
        ("src/private.rs", ""),
        ("src/silent.rs", ""),
        ("src/top.rs", "pub mod guided;\npub mod inner;\n"),
        ("src/top/guided.rs", "pub mod wire;\n"),
        ("src/top/guided/wire.rs", ""),
        ("src/top/inner.rs", ""),
        (
            "README.md",
            "Use `by_item::Item`, `top::Top` and [this](src/by_file.rs). A silent failure.\n",
        ),
        ("docs/deep/guide.md", "`asupersync::top::guided`\n"),
    ] {
        std::fs::write(root.join(name), source).expect("write planted file");
    }
    assert_eq!(
        census(&root)["undocumented_modules"]["new"],
        json!([
            {"module": "no_bead", "path": "src/no_bead.rs"},
            {"module": "silent", "path": "src/silent.rs"},
            {"module": "top::inner", "path": "src/top/inner.rs"},
        ])
    );
}
