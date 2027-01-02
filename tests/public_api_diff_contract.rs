//! Contract for `scripts/public_api_diff.py` (asupersync-bi2462.139), the public API surface
//! diff behind the v0.4.3 compatibility gate. The fixtures are rendered by the pinned
//! toolchain's rustdoc, so a change in the rustdoc JSON format fails here before it can
//! silently blind the lane.

use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "support/test_dir.rs"]
mod test_dir;
use test_dir::TestDir;

const BASE: &str = r"
pub mod pool {
    #[derive(Debug, Clone)]
    pub struct Handle<T> {
        pub value: T,
        slot: u8,
    }

    impl<T: Clone> Handle<T> {
        pub fn new(value: T) -> Self {
            Self { value, slot: 0 }
        }
    }

    pub enum Event {
        Opened,
        Closed { code: u16 },
    }

    pub trait Source: Send {
        fn next(&mut self) -> Option<u32>;
    }

    pub struct Settings {
        pub limit: usize,
    }
}

pub use pool::Handle;
";

/// Only compatible growth: a new function, a provided trait method, and a public field on a
/// struct that already had a private one (so nobody outside could construct it).
const ADDITIVE: &str = r#"
pub mod pool {
    #[derive(Debug, Clone)]
    pub struct Handle<T> {
        pub value: T,
        pub label: &'static str,
        slot: u8,
    }

    impl<T: Clone> Handle<T> {
        pub fn new(value: T) -> Self {
            Self { value, label: "", slot: 0 }
        }
    }

    pub enum Event {
        Opened,
        Closed { code: u16 },
    }

    pub trait Source: Send {
        fn next(&mut self) -> Option<u32>;
        fn size_hint(&self) -> usize {
            0
        }
    }

    pub struct Settings {
        pub limit: usize,
    }
}

pub use pool::Handle;

pub fn helper() -> u8 {
    1
}
"#;

/// Five planted breaks: a lost `Debug`, a changed return type, a variant on an exhaustive enum,
/// a required trait method, and a field on a constructible struct.
const BROKEN: &str = r"
pub mod pool {
    #[derive(Clone)]
    pub struct Handle<T> {
        pub value: T,
        slot: u8,
    }

    impl<T: Clone> Handle<T> {
        pub fn new(value: T) -> Option<Self> {
            Some(Self { value, slot: 0 })
        }
    }

    pub enum Event {
        Opened,
        Closed { code: u16 },
        Reset,
    }

    pub trait Source: Send {
        fn next(&mut self) -> Option<u32>;
        fn reset(&mut self);
    }

    pub struct Settings {
        pub limit: usize,
        pub burst: usize,
    }
}

pub use pool::Handle;
";

/// A private field of a concrete type that is neither `Send` nor `Sync`.
const LOST_SEND: &str = r"
pub mod pool {
    #[derive(Debug, Clone)]
    pub struct Handle<T> {
        pub value: T,
        slot: u8,
        owner: std::rc::Rc<()>,
    }
}
";

/// A private field that is `Send` only when `T` is also `Sync`.
const TIGHTER_SEND: &str = r"
pub mod pool {
    #[derive(Debug, Clone)]
    pub struct Handle<T> {
        pub value: T,
        slot: u8,
        shared: std::sync::Arc<T>,
    }
}
";

/// `Handle` alone, as it is in `BASE`.
const HANDLE: &str = r"
pub mod pool {
    #[derive(Debug, Clone)]
    pub struct Handle<T> {
        pub value: T,
        slot: u8,
    }
}
";

fn scratch() -> TestDir {
    TestDir::new("public_api_diff_contract_")
}

/// The toolchain's own rustdoc: `$RUSTDOC`, else the one beside the cargo that built this
/// test, else `rustdoc` on PATH (resolved by rustup through rust-toolchain.toml).
fn rustdoc() -> PathBuf {
    if let Some(explicit) = std::env::var_os("RUSTDOC") {
        return PathBuf::from(explicit);
    }
    let beside_cargo = Path::new(env!("CARGO")).with_file_name("rustdoc");
    if beside_cargo.is_file() {
        return beside_cargo;
    }
    PathBuf::from("rustdoc")
}

fn render(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.rs"));
    std::fs::write(&src, source).expect("write fixture");
    let out = dir.join(name);
    let status = Command::new(rustdoc())
        .args(["--edition", "2024", "--crate-name", "surface_fixture"])
        .args(["-Z", "unstable-options", "--output-format", "json", "-o"])
        .arg(&out)
        .arg(&src)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .expect("rustdoc must run");
    assert!(status.success(), "rustdoc failed on the {name} fixture");
    out.join("surface_fixture.json")
}

fn diff(base: &Path, head: &Path) -> (i32, String) {
    let output = Command::new("python3")
        .arg("scripts/public_api_diff.py")
        .arg("diff")
        .arg(base)
        .arg(head)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("python3 must run the diff");
    let stdout = String::from_utf8(output.stdout).expect("utf-8 diff output");
    eprintln!(
        "public_api_diff exit={:?}\n{stdout}{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.code().expect("diff exited normally"), stdout)
}

#[test]
fn an_unchanged_surface_diffs_clean() {
    let dir = scratch();
    let base = render(&dir, "unchanged", BASE);
    assert_eq!(diff(&base, &base), (0, String::new()));
}

#[test]
fn compatible_growth_is_reported_but_passes() {
    let dir = scratch();
    let (code, out) = diff(
        &render(&dir, "base_a", BASE),
        &render(&dir, "additive", ADDITIVE),
    );
    assert_eq!(code, 0, "only additions: the gate must pass");
    let lines: Vec<&str> = out.lines().collect();
    assert!(!lines.is_empty(), "the additions are still listed");
    assert!(
        lines.iter().all(|l| l.starts_with("+ ")),
        "nothing but additions: {lines:?}"
    );
    for expected in [
        "+ fn surface_fixture::helper fn() -> u8",
        "+ trait_fn surface_fixture::pool::Source::size_hint provided fn(&Self) -> usize",
        "+ field surface_fixture::pool::Handle.label: &'static str",
    ] {
        assert!(lines.contains(&expected), "missing {expected:?}");
    }
}

/// The bounds that rustdoc derives from private fields are left out of the surface when they name
/// no parameter. This is the other side of that rule: a field that costs a caller the trait shows.
#[test]
fn a_private_field_that_costs_an_auto_trait_is_flagged() {
    let dir = scratch();
    let base = render(&dir, "handle", HANDLE);
    let marker = "impl surface_fixture::pool::Handle: core::marker::";

    let (code, out) = diff(&base, &render(&dir, "lost_send", LOST_SEND));
    assert_eq!(code, 1, "a lost `Send` must fail the gate");
    for lost in ["Send", "Sync"] {
        let gone = format!("- {marker}{lost} [impl<T> where T: core::marker::{lost}]");
        assert!(out.lines().any(|l| l == gone), "missing {gone:?} in {out}");
    }
    assert!(
        !out.contains(&format!("- {marker}Unpin")),
        "`Rc` is `Unpin`: {out}"
    );

    let (code, out) = diff(&base, &render(&dir, "tighter_send", TIGHTER_SEND));
    assert_eq!(
        code, 1,
        "a stricter condition for `Send` must fail the gate"
    );
    for side in ["~- ", "~+ "] {
        let changed = format!("{side}{marker}Send [impl<T> where ");
        assert!(
            out.lines().any(|l| l.starts_with(&changed)),
            "missing {changed:?} in {out}"
        );
    }
}

/// A toolchain that adds an unstable auto trait would put one line per public type into every diff.
#[test]
fn only_stable_auto_traits_are_part_of_the_surface() {
    let dir = scratch();
    let output = Command::new("python3")
        .args(["scripts/public_api_diff.py", "surface"])
        .arg(render(&dir, "markers", HANDLE))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("python3 must print the surface");
    assert!(output.status.success(), "surface failed: {output:?}");
    let surface = String::from_utf8(output.stdout).expect("utf-8 surface");
    let mut markers: Vec<&str> = surface
        .lines()
        .filter_map(|l| l.strip_prefix("impl surface_fixture::pool::Handle: core::marker::"))
        .filter_map(|l| l.split(' ').next())
        .collect();
    markers.sort_unstable();
    assert_eq!(markers, ["Send", "Sync", "Unpin"], "in {surface}");
}

#[test]
fn every_planted_break_is_flagged_in_its_class() {
    let dir = scratch();
    let (code, out) = diff(
        &render(&dir, "base_b", BASE),
        &render(&dir, "broken", BROKEN),
    );
    assert_eq!(code, 1, "a broken surface must fail the gate");
    let lines: Vec<&str> = out.lines().collect();
    for expected in [
        // Removed: both public paths of the type lose the impl.
        "- impl surface_fixture::Handle: core::fmt::Debug [impl<T: core::fmt::Debug>]",
        "- impl surface_fixture::pool::Handle: core::fmt::Debug [impl<T: core::fmt::Debug>]",
        // Breaking additions.
        "! variant surface_fixture::pool::Event::Reset",
        "! trait_fn surface_fixture::pool::Source::reset required fn(&mut Self)",
        "! field surface_fixture::pool::Settings.burst: usize",
        // Changed signature: shown old and new.
        "~- method surface_fixture::pool::Handle::new [impl<T: core::clone::Clone>] fn(T) -> Self",
        "~+ method surface_fixture::pool::Handle::new [impl<T: core::clone::Clone>] fn(T) -> core::option::Option<Self>",
    ] {
        assert!(
            lines.contains(&expected),
            "missing {expected:?} in {lines:?}"
        );
    }
    assert!(
        lines.iter().all(|l| !l.starts_with("+ ")),
        "nothing in BROKEN is a plain addition: {lines:?}"
    );
}

/// A package that is called `asupersync` and holds nothing but `source`.
fn package(dir: &Path, name: &str, source: &str) -> PathBuf {
    let folder = dir.join(name);
    std::fs::create_dir_all(folder.join("src")).expect("create the package");
    std::fs::write(
        folder.join("Cargo.toml"),
        "[package]\nname = \"asupersync\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .expect("write its manifest");
    std::fs::write(folder.join("src/lib.rs"), source).expect("write its source");
    folder
}

fn compare(head: &Path, base: &str) -> (i32, String, String) {
    let output = Command::new("python3")
        .args(["scripts/public_api_diff.py", "compare", "--head"])
        .arg(head)
        .arg(base)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("python3 must run the comparison");
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).expect("utf-8 output");
    let (stdout, stderr) = (text(output.stdout), text(output.stderr));
    let code = output.status.code().expect("compare exited normally");
    eprintln!("compare exit={code}\n{stdout}{stderr}");
    (code, stdout, stderr)
}

#[test]
fn compare_builds_both_sides() {
    let dir = scratch();
    let base = package(&dir, "base", BASE);
    let base = base.to_str().expect("a utf-8 path");
    let header = format!("== default against {base}");
    let differences = |out: &str| -> Vec<String> {
        out.lines()
            .filter(|l| ["- ", "! ", "~- ", "~+ "].iter().any(|m| l.starts_with(m)))
            .map(str::to_owned)
            .collect()
    };

    let (code, out, _) = compare(&package(&dir, "additive", ADDITIVE), base);
    assert_eq!(code, 0, "only additions: the gate must pass");
    assert!(out.lines().any(|l| l == header), "no {header:?} in {out}");
    assert_eq!(differences(&out), Vec::<String>::new());

    let (code, out, _) = compare(&package(&dir, "broken", BROKEN), base);
    assert_eq!(code, 1, "a broken surface must fail the gate");
    assert!(out.lines().any(|l| l == header), "no {header:?} in {out}");
    let found = differences(&out);
    for expected in [
        "- impl asupersync::Handle: core::fmt::Debug [impl<T: core::fmt::Debug>]",
        "! variant asupersync::pool::Event::Reset",
    ] {
        assert!(found.iter().any(|l| l == expected), "missing {expected:?}");
    }
}

/// A side that cannot be built or found is no result. It must not read like "nothing has changed".
#[test]
fn compare_without_both_sides_is_no_result() {
    let dir = scratch();
    let good = package(&dir, "good", BASE);
    let broken_build = package(&dir, "broken_build", "pub fn lost() -> Missing {}");
    let empty = package(&dir, "empty", "fn private() {}");
    let path = |p: &Path| p.to_str().expect("a utf-8 path").to_owned();
    for (head, base) in [
        (&good, path(&empty)),
        (&good, path(&broken_build)),
        (&broken_build, path(&good)),
        (&good, path(&dir.join("nowhere"))),
        (&good, "4a623b4".to_owned()),
    ] {
        let (code, out, err) = compare(head, &base);
        assert_eq!(code, 3, "head {}, base {base}", head.display());
        assert!(err.contains("not compared: "), "no reason in {err}");
        assert!(
            !out.contains("==") && !out.contains("removed="),
            "reads like a result: {out}"
        );
    }
}

/// The comparison of this crate. It builds the documentation of the crate and of every base, so it
/// runs only on request, see the head of the script. A base is a release or a pushed commit.
#[test]
#[ignore = "builds the documentation of whole crates: name the bases in ASUPERSYNC_API_BASES"]
fn the_public_surface_only_grew() {
    let list = |name: &str| -> Vec<String> {
        std::env::var(name)
            .unwrap_or_default()
            .split(',')
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    };
    let bases = list("ASUPERSYNC_API_BASES");
    assert!(
        !bases.is_empty(),
        "name a base in ASUPERSYNC_API_BASES, for example 0.4.3,0.7.0"
    );
    let mut command = Command::new("python3");
    command
        .args(["scripts/public_api_diff.py", "compare"])
        .current_dir(env!("CARGO_MANIFEST_DIR"));
    for profile in list("ASUPERSYNC_API_PROFILES") {
        command.args(["--profile", &profile]);
    }
    let status = command
        .args(bases)
        .status()
        .expect("python3 must run the comparison");
    assert_eq!(
        status.code(),
        Some(0),
        "1: the lines above are gone or changed. 3: there is no result."
    );
}
