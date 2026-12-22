//! WASM cfg/profile compile invariants (3qv04.8.2.1).

#![allow(missing_docs)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const WASM_PROFILES: &[&str] = &[
    "wasm-browser-minimal",
    "wasm-browser-dev",
    "wasm-browser-prod",
    "wasm-browser-deterministic",
];

const LEAK_FRONTIER_FILES: &[&str] = &[
    "src/config.rs",
    "src/http/h1/listener.rs",
    "src/http/h1/server.rs",
    "src/net/tcp/mod.rs",
    "src/net/tcp/socket.rs",
    "src/runtime/reactor/source.rs",
    "src/trace/file.rs",
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn cargo_bin() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string())
}

fn render_output(output: &Output) -> String {
    format!(
        "status: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn run_cargo_check(args: &[&str], target_dir: &str) -> Output {
    Command::new(cargo_bin())
        .current_dir(repo_root())
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_TARGET_DIR", target_dir)
        .args(args)
        .output()
        .expect("failed to spawn cargo")
}

fn parse_feature_enables(manifest: &str, feature: &str) -> Vec<String> {
    let enables = try_parse_feature_enables(manifest, feature);
    assert!(
        enables.is_some(),
        "feature `{feature}` not found in [features]"
    );
    enables.unwrap_or_default()
}

fn feature_closure(manifest: &str, root: &str) -> std::collections::BTreeSet<String> {
    let mut visited = std::collections::BTreeSet::new();
    let mut stack = vec![root.to_string()];
    while let Some(feat) = stack.pop() {
        if !visited.insert(feat.clone()) {
            continue;
        }
        if let Some(enables) = try_parse_feature_enables(manifest, &feat) {
            for dep in enables {
                if !dep.starts_with("dep:") && !dep.contains('/') {
                    stack.push(dep);
                }
            }
        }
    }
    visited
}

fn try_parse_feature_enables(manifest: &str, feature: &str) -> Option<Vec<String>> {
    let features_section = manifest.split("[features]").nth(1)?;
    let prefix = format!("{feature} =");
    let mut lines = features_section.lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed != "[features]" {
            break;
        }
        if !trimmed.starts_with(&prefix) {
            continue;
        }
        let mut buf = trimmed[prefix.len()..].trim().to_string();
        let start = buf.find('[')?;
        while !buf[start..].contains(']') {
            let next_line = lines.next()?;
            let cleaned = next_line.split('#').next().unwrap_or("").trim();
            buf.push(' ');
            buf.push_str(cleaned);
        }
        let end = start + buf[start..].find(']')?;
        let body = &buf[start + 1..end];
        return Some(
            body.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| item.trim_matches('"').to_string())
                .collect(),
        );
    }
    None
}

fn wasm32_compile_error_features(lib_rs: &str) -> Vec<String> {
    // Extract every feature X guarded by:
    //   #[cfg(all(target_arch = "wasm32", feature = "X"))]
    //   compile_error!(...);
    let mut forbidden = Vec::new();
    let lines: Vec<&str> = lib_rs.lines().collect();
    for i in 0..lines.len() {
        let line = lines[i].trim();
        if !line.starts_with("#[cfg(all(target_arch = \"wasm32\", feature = \"") {
            continue;
        }
        let Some(rest) = line.strip_prefix("#[cfg(all(target_arch = \"wasm32\", feature = \"")
        else {
            continue;
        };
        let Some(end) = rest.find("\"))]").filter(|_| rest.ends_with("\"))]")) else {
            continue;
        };
        let feat = &rest[..end];
        if lines
            .get(i + 1)
            .is_some_and(|next| next.trim().starts_with("compile_error!("))
        {
            forbidden.push(feat.to_string());
        }
    }
    forbidden
}

fn check_browser_profiles_transitive_closure(
    manifest: &str,
    lib_rs: &str,
) -> Result<(), String> {
    let forbidden = wasm32_compile_error_features(lib_rs);
    if forbidden.is_empty() {
        return Err("expected at least one wasm32 compile_error! feature guard in src/lib.rs".into());
    }
    for profile in WASM_PROFILES {
        let closure = feature_closure(manifest, profile);
        for feat in &forbidden {
            if closure.contains(feat) {
                return Err(format!(
                    "{profile} transitively enables `{feat}`, which is forbidden on wasm32 by src/lib.rs"
                ));
            }
        }
    }
    Ok(())
}

#[test]
fn wasm_browser_profiles_include_runtime_core_and_forbid_native_runtime() {
    let manifest = std::fs::read_to_string(repo_root().join("Cargo.toml"))
        .expect("Cargo.toml must be readable");
    let lib_rs = std::fs::read_to_string(repo_root().join("src/lib.rs"))
        .expect("src/lib.rs must be readable");
    for profile in WASM_PROFILES {
        let enables = parse_feature_enables(&manifest, profile);
        assert!(
            enables.iter().any(|name| name == "runtime-core"),
            "{profile} must enable runtime-core so default-features = false, features = [{profile}] is self-sufficient; omitting it was the unresolved-serde wasm consumer defect"
        );
        assert!(
            !enables.iter().any(|name| name == "native-runtime"),
            "{profile} must not directly list native-runtime in its top-level browser profile feature list"
        );
    }
    check_browser_profiles_transitive_closure(&manifest, &lib_rs)
        .expect("browser profiles must not transitively enable any wasm32 compile_error! feature");

    // Verify the closure actually traversed multi-line tables (`runtime-core` -> `full-runtime` -> `full-platform`).
    let prod_closure = feature_closure(&manifest, "wasm-browser-prod");
    assert!(
        prod_closure.contains("full-platform"),
        "expected multi-line closure traversal to reach full-platform from wasm-browser-prod"
    );

    // Negative control: a planted indirect edge (`full-platform` -> `io-uring`) must fail.
    let poisoned = manifest.replacen(
        "full-platform = [",
        "full-platform = [\"io-uring\", ",
        1,
    );
    assert!(
        check_browser_profiles_transitive_closure(&poisoned, &lib_rs).is_err(),
        "transitive closure check must reject a planted indirect edge to a wasm32-forbidden feature"
    );

    let naive_prod = ["wasm-runtime", "browser-io"];
    let prod = parse_feature_enables(&manifest, "wasm-browser-prod");
    assert_ne!(
        prod.iter().map(String::as_str).collect::<Vec<_>>(),
        naive_prod,
        "the naive wasm-browser-prod list without runtime-core must not return"
    );
    let desktop = parse_feature_enables(&manifest, "desktop-runtime-profile");
    assert!(
        desktop.iter().any(|name| name == "runtime-core"),
        "desktop-runtime-profile must keep runtime-core"
    );
    assert!(
        desktop.iter().any(|name| name == "native-runtime"),
        "desktop-runtime-profile must keep native-runtime"
    );
}

#[test]
fn wasm_browser_profiles_exclude_forbidden_features_transitively() {
    let source = std::fs::read_to_string(repo_root().join("src/lib.rs")).unwrap();
    let forbidden: Vec<_> = source
        .lines()
        .zip(source.lines().skip(1))
        .filter(|(_, next)| next.starts_with("compile_error!"))
        .filter_map(|(guard, _)| {
            guard
                .strip_prefix("#[cfg(all(target_arch = \"wasm32\", feature = \"")?
                .strip_suffix("\"))]")
        })
        .collect();
    assert!(forbidden.contains(&"native-runtime"));

    // Ask Cargo to resolve the full graph, including nested, multiline bundles.
    for profile in WASM_PROFILES {
        let output = Command::new(cargo_bin())
            .current_dir(repo_root())
            .args([
                "tree",
                "--locked",
                "--offline",
                "-p",
                "asupersync",
                "--target=wasm32-unknown-unknown",
                "--no-default-features",
                "--features",
                profile,
                "--edges=normal",
                "--depth=0",
                "--prefix=none",
                "--format={f}",
            ])
            .output()
            .expect("failed to resolve wasm features");
        assert!(
            output.status.success(),
            "{profile}: {}",
            render_output(&output)
        );
        let features = String::from_utf8(output.stdout).unwrap();
        let enabled: Vec<_> = features.trim().split(',').collect();
        assert!(
            enabled.contains(profile),
            "{profile} missing from {features}"
        );
        for feature in &forbidden {
            assert!(!enabled.contains(feature), "{profile} enables {feature}");
        }
    }
}

#[test]
fn canonical_wasm_profiles_match_browser_matrix() {
    let mut profiles = WASM_PROFILES.to_vec();
    profiles.sort_unstable();
    profiles.dedup();
    assert_eq!(
        profiles.len(),
        WASM_PROFILES.len(),
        "canonical wasm profile list must stay unique"
    );
    assert_eq!(
        WASM_PROFILES,
        &[
            "wasm-browser-minimal",
            "wasm-browser-dev",
            "wasm-browser-prod",
            "wasm-browser-deterministic",
        ]
    );
}

#[test]
fn known_native_leak_frontier_files_exist() {
    for file in LEAK_FRONTIER_FILES {
        assert!(
            Path::new(file).exists(),
            "expected hotspot file to exist: {file}"
        );
    }
}

#[test]
fn leak_frontier_covers_prior_regressions() {
    for expected in [
        "src/config.rs",
        "src/runtime/reactor/source.rs",
        "src/net/tcp/socket.rs",
        "src/trace/file.rs",
    ] {
        assert!(
            LEAK_FRONTIER_FILES.contains(&expected),
            "leak frontier must include prior regression hotspot: {expected}"
        );
    }
}

#[test]
#[ignore = "runs cargo check across the canonical wasm profile matrix; invoke through rch"]
fn wasm_profile_matrix_compile_closure_holds() {
    for profile in WASM_PROFILES {
        let target_dir = format!("/tmp/asupersync-wasm-cfg-{profile}-{}", std::process::id());
        let output = run_cargo_check(
            &[
                "check",
                "-p",
                "asupersync",
                "--lib",
                "--target",
                "wasm32-unknown-unknown",
                "--no-default-features",
                "--features",
                profile,
            ],
            &target_dir,
        );
        assert!(
            output.status.success(),
            "wasm profile `{profile}` regressed; expected native surfaces to stay out of the wasm closure.\nKnown hotspot files:\n{}\n{}",
            LEAK_FRONTIER_FILES.join("\n"),
            render_output(&output)
        );
    }
}

#[test]
#[ignore = "runs native cargo check backstop after wasm cfg changes; invoke through rch"]
fn native_all_targets_backstop_holds() {
    let target_dir = format!("/tmp/asupersync-native-backstop-{}", std::process::id());
    let output = run_cargo_check(&["check", "-p", "asupersync", "--all-targets"], &target_dir);
    assert!(
        output.status.success(),
        "native backstop regressed after wasm cfg changes.\n{}",
        render_output(&output)
    );
}
