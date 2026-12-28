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

/// `feature` and every feature that it selects, directly or through others.
fn selected_features(features: &BTreeMap<String, Vec<String>>, feature: &str) -> BTreeSet<String> {
    let mut selected = BTreeSet::new();
    let mut open = vec![feature.to_string()];
    while let Some(name) = open.pop() {
        if let Some(members) = features.get(&name)
            && selected.insert(name)
        {
            open.extend(members.iter().cloned());
        }
    }
    selected
}

#[test]
fn default_features_do_not_enable_test_internals_for_downstream_consumers() {
    let manifest = fs::read_to_string(CARGO_TOML).expect("read Cargo.toml");
    let features = feature_arrays(&manifest);
    let default = features.get("default").expect("default feature row");

    // `runtime-core` is an empty compatibility marker for the planned runtime module
    // split (0967799e0). `native-runtime` brings the crates that reach the operating
    // system, `process` the child-process module, and `service-protocols` everything
    // else that a default build has always had (7a1ff43bf). The downstream compiler
    // cells in tests/fixtures/process-gate-consumer cover the smaller selections.
    assert_eq!(
        default,
        &[
            "proc-macros",
            "nightly-outcome-try",
            "runtime-core",
            "native-runtime",
            "process",
            "service-protocols",
        ],
        "default features must stay production-safe; test-internals is opt-in"
    );
    assert!(
        features.get("runtime-core").is_some_and(Vec::is_empty),
        "`runtime-core` must stay empty until its module gate exists"
    );
    let selected = selected_features(&features, "default");
    assert!(
        selected.contains("full-concurrency"),
        "the default reaches its features through `service-protocols`: {selected:?}"
    );
    assert!(
        !selected.contains("test-internals"),
        "test-internals must never be in the default feature set, not even through another feature"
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
    let manifest = fs::read_to_string(CARGO_TOML).expect("read Cargo.toml");
    let features = feature_arrays(&manifest);

    assert!(
        readme
            .contains("| `test-internals` | Expose test-only helpers (not for production) | No |"),
        "README feature table must document test-internals as non-default"
    );
    assert!(
        readme.contains(
            "default feature set, which holds the whole\nruntime; test-only internals are opt-in"
        ),
        "README must explain the production default feature boundary"
    );
    // The table says of each feature whether a default build has it.
    let selected = selected_features(&features, "default");
    let table = readme.split("### Feature Flags\n").nth(1);
    let table = table.expect("README feature section");
    for feature in features.keys().filter(|name| *name != "default") {
        let row = table
            .lines()
            .find(|line| line.starts_with(&format!("| `{feature}` |")));
        if let Some(row) = row {
            assert_eq!(
                row.ends_with(" No |"),
                !selected.contains(feature),
                "the README's default column is wrong for `{feature}`: {row}"
            );
        }
    }
    let default = features.get("default").expect("default feature row");
    let quoted: Vec<String> = default.iter().map(|name| format!("\"{name}\"")).collect();
    assert!(
        agents.contains(&format!("\ndefault = [{}]\n", quoted.join(", "))),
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

/// A program outside this workspace that compiles the Rust samples of the guides for users.
const GUIDE_CONSUMER: &str = "tests/fixtures/ucr01-host-worker-pump-consumer";

/// A source file that compiles the Rust samples of guides, each guide by one
/// `#[doc = include_str!(...)]`.
struct GuideCrate {
    path: String,
    /// It sees the test-only API although its guides do not ask for it.
    sees_test_api: bool,
    /// The features of `asupersync` that it is built with and that a reader has to add.
    features: Vec<String>,
}

fn guide_crates() -> Vec<GuideCrate> {
    let guide_crate = |path: String, sees_test_api, features| GuideCrate {
        path,
        sees_test_api,
        features,
    };
    let manifest = fs::read_to_string(format!("{GUIDE_CONSUMER}/Cargo.toml"));
    let groups = feature_arrays(&manifest.expect("read the manifest of the guides' program"));
    assert!(!groups.is_empty(), "the guides' program has no groups");
    let mut crates = vec![
        guide_crate("src/lib.rs".to_string(), true, Vec::new()),
        guide_crate(format!("{GUIDE_CONSUMER}/src/lib.rs"), false, Vec::new()),
        guide_crate(
            "asupersync-tokio-compat/src/lib.rs".to_string(),
            true,
            Vec::new(),
        ),
    ];
    crates.extend(groups.into_iter().map(|(group, members)| {
        let features = members
            .iter()
            .filter_map(|member| member.strip_prefix("asupersync/"))
            .map(String::from)
            .collect();
        guide_crate(format!("{GUIDE_CONSUMER}/src/{group}.rs"), false, features)
    }));
    crates
}

/// The features that a reader needs for the Rust samples of a guide and that the text above
/// the first sample does not name.
fn unnamed_features<'a>(markdown: &str, features: &'a [String]) -> Vec<&'a str> {
    let first = fences(markdown)
        .iter()
        .find(|f| f.is_rust())
        .map(|f| f.line);
    let above: Vec<&str> = markdown
        .lines()
        .take(first.unwrap_or(usize::MAX) - 1)
        .collect();
    let is_named = |feature: &str| {
        above
            .iter()
            .any(|line| line.contains(&format!("`{feature}`")))
    };
    let names = features.iter().map(String::as_str);
    names.filter(|feature| !is_named(feature)).collect()
}

const REPORT: &str = "a report that quotes the code as it was on its date";
const DESIGN: &str = "a design or a decision, whose code need not exist";
const OUTLINE: &str = "signatures without bodies, and patterns that are forbidden";
const MARKER: &str = "the comment that a maintainer copies";

/// Documents whose Rust code no crate compiles, and why. An entry is the start of a path.
const UNCOMPILED_DOCUMENTS: [(&str, &str); 27] = [
    ("docs/MEMORY_ORDERING_OPTIMIZATION", REPORT),
    ("docs/THREAT_MODEL.md", OUTLINE),
    ("docs/adr/", DESIGN),
    ("docs/analysis/", REPORT),
    ("docs/atp_rq_adaptive_design.md", DESIGN),
    ("docs/atp_rq_source_first_correctness_review.md", REPORT),
    ("docs/audits/", REPORT),
    ("docs/calm_analysis.md", DESIGN),
    ("docs/design/", DESIGN),
    ("docs/e2e_hardening_consolidation.md", REPORT),
    ("docs/epoch_tracking_design.md", DESIGN),
    ("docs/fuzz/", REPORT),
    ("docs/kernel_fast_path_prototype_contract.md", DESIGN),
    ("docs/perf/", REPORT),
    ("docs/plans/", DESIGN),
    ("docs/runtime_state_contention_inventory.md", REPORT),
    ("docs/semantic_enablement_faq.md", MARKER),
    ("docs/semantic_lint_", MARKER),
    ("docs/structured_concurrency_span_model.md", DESIGN),
    ("docs/tokio_adapter_boundary_architecture.md", OUTLINE),
    (
        "docs/tokio_db_pool_transaction_observability_contracts.md",
        OUTLINE,
    ),
    ("docs/tokio_fs_process_signal_e2e.md", OUTLINE),
    ("docs/tokio_process_lifecycle_parity.md", OUTLINE),
    ("docs/tokio_retry_idempotency_failure_contracts.md", OUTLINE),
    ("docs/wasm_api_surface_census.md", REPORT),
    ("docs/wasm_hotpath_audit.md", REPORT),
    ("docs/wasm_loser_drain_audit.md", REPORT),
];

/// A fenced code block of a Markdown text.
struct Fence<'a> {
    line: usize,
    label: &'a str,
    /// The line above the block.
    above: &'a str,
    body: Vec<&'a str>,
}

impl Fence<'_> {
    fn has(&self, word: &str) -> bool {
        self.label.split([',', ' ']).any(|part| part == word)
    }

    /// Whether rustdoc takes the block for Rust. It does so without any label, too.
    fn is_rust(&self) -> bool {
        let of_rustdoc = |part: &str| {
            [
                "",
                "ignore",
                "no_run",
                "should_panic",
                "compile_fail",
                "test_harness",
            ]
            .contains(&part)
                || part.starts_with("edition")
                || part.starts_with("E0")
        };
        self.has("rust") || self.label.split([',', ' ']).all(of_rustdoc)
    }
}

/// The fenced code blocks of a Markdown text, those in quotes and lists too.
fn fences(markdown: &str) -> Vec<Fence<'_>> {
    let mut done = Vec::new();
    let mut open: Option<(&str, Fence<'_>)> = None;
    let mut above = "";
    for (index, raw) in markdown.lines().enumerate() {
        let line = raw.trim_start_matches(['>', ' ']);
        let tick = if line.starts_with('~') { '~' } else { '`' };
        let (mark, label) = line.split_at(line.len() - line.trim_start_matches(tick).len());
        let label = label.trim();
        match open.take() {
            Some((opened, fence)) if mark.starts_with(opened) && label.is_empty() => {
                done.push(fence);
            }
            Some((opened, mut fence)) => {
                fence.body.push(raw);
                open = Some((opened, fence));
            }
            None if mark.len() >= 3 && !label.contains('`') => {
                let fence = Fence {
                    line: index + 1,
                    label,
                    above,
                    body: Vec::new(),
                };
                open = Some((mark, fence));
            }
            None => {}
        }
        above = raw;
    }
    done.extend(open.map(|(_, fence)| fence));
    done
}

/// What keeps the samples of a guide from being checked, and how many samples are compiled.
///
/// `needs_public_names`: the crate that compiles the guide sees the test-only API, the
/// readers do not, and so the compiler cannot tell that a sample is wrong.
fn guide_gaps(markdown: &str, needs_public_names: bool) -> (Vec<String>, usize) {
    const TEST_ONLY: [&str; 6] = [
        "for_testing(",
        "for_request(",
        "new_for_test",
        "new_ephemeral",
        "test_utils",
        "test_logging",
    ];
    let is_test = |line: &&str| {
        let line = line.trim_start();
        line.starts_with("#[") && (line.contains("test]") || line.contains("test("))
    };
    let mut gaps = Vec::new();
    let mut compiled = 0;
    let mut seen = 0;
    for fence in fences(markdown).iter().filter(|fence| fence.is_rust()) {
        let mut gap = |what: &str| gaps.push(format!("line {}: {what}", fence.line));
        seen += 1;
        if fence.label.is_empty() {
            gap("no label, and rustdoc takes such a block for Rust");
            continue;
        }
        if fence.has("ignore") {
            if !(fence.above.starts_with("<!-- ") && fence.above.contains("asupersync-")) {
                gap("`ignore` without a comment above it that gives a reason and a bead");
            }
            continue;
        }
        compiled += 1;
        if fence.body.iter().any(is_test) && !fence.has("test_harness") {
            gap("a test function in a block without `test_harness` is never compiled");
        }
        for name in TEST_ONLY {
            if needs_public_names && fence.body.iter().any(|line| line.contains(name)) {
                gap(&format!("`{name}` is not in the public API"));
            }
        }
    }
    if seen > 0 && compiled == 0 {
        gaps.push("not one sample is compiled".to_string());
    }
    (gaps, compiled)
}

/// The names in `code` that are called or are part of a path: `f(`, `m!(`, `a::` and `::B`.
fn called_names(code: &str) -> Vec<&str> {
    let is_name = |c: char| c.is_alphanumeric() || c == '_';
    let mut names = Vec::new();
    let mut from = 0;
    while let Some(start) = code[from..].find(is_name).map(|at| from + at) {
        let after = &code[start..];
        let end = start + after.find(|c| !is_name(c)).unwrap_or(after.len());
        let rest = &code[end..];
        let path = code[..start].ends_with("::") || rest.starts_with("::");
        if path || rest.starts_with('(') || rest.starts_with("!(") {
            names.push(&code[start..end]);
        }
        from = end;
    }
    names.retain(|name| name.len() > 1 && !name.starts_with(|c: char| c.is_ascii_digit()));
    names
}

/// The replacement tables of a guide: what a reader writes instead of a Tokio call must be in
/// a sample that a compiler has seen. The result has the names of these tables that no
/// compiled sample uses.
///
/// Such a table has a later column whose head names Asupersync, and none for a status.
fn unproven_replacements(markdown: &str) -> Vec<String> {
    let fences = fences(markdown);
    let compiled = fences
        .iter()
        .filter(|fence| fence.is_rust() && !fence.has("ignore"));
    let used: BTreeSet<&str> = compiled
        .flat_map(|fence| &fence.body)
        .flat_map(|line| line.split(|c: char| !(c.is_alphanumeric() || c == '_')))
        .collect();
    let in_a_fence = |number: usize| {
        let mut spans = fences.iter().map(|f| f.line..=f.line + f.body.len() + 1);
        spans.any(|span| span.contains(&number))
    };

    let mut unproven = Vec::new();
    let mut in_a_table = false;
    // Of the open table; `None` in a table of another kind.
    let mut column: Option<usize> = None;
    for (index, line) in markdown.lines().enumerate() {
        let is_head = !in_a_table;
        in_a_table = line.starts_with('|') && !in_a_fence(index + 1);
        if !in_a_table {
            continue;
        }
        // `\|` is a character of a cell.
        let row = line.replace("\\|", "\u{1}");
        let cells: Vec<&str> = row.trim_matches('|').split('|').collect();
        if is_head {
            let heads: Vec<String> = cells.iter().map(|cell| cell.to_lowercase()).collect();
            let ours = heads.iter().rposition(|head| head.contains("asupersync"));
            let has_status = heads.iter().any(|head| head.contains("status"));
            column = ours.filter(|at| *at > 0 && !has_status);
            continue;
        }
        let Some(cell) = column.and_then(|column| cells.get(column)) else {
            continue;
        };
        for code in cell.split('`').skip(1).step_by(2) {
            for name in called_names(code) {
                if !used.contains(name) {
                    unproven.push(format!("line {}: no sample uses `{name}`", index + 1));
                }
            }
        }
    }
    unproven
}

/// The guides that `source` compiles, each with whether its samples are written for the
/// test-only API: those in the module `test_internals_guide_doctests` are.
fn compiled_guides(source: &str) -> BTreeMap<String, bool> {
    let internal = source
        .split("mod test_internals_guide_doctests {")
        .nth(1)
        .and_then(|rest| rest.split("\n}").next())
        .unwrap_or_default();
    source
        .lines()
        .filter_map(|line| line.trim().strip_prefix("#[doc = include_str!(\""))
        .filter_map(|line| line.split_once("\")]"))
        .map(|(path, _)| {
            let for_test_api = internal.contains(&format!("\"{path}\""));
            (path.trim_start_matches("../").to_string(), for_test_api)
        })
        .collect()
}

fn markdown_files(directory: &str) -> Vec<String> {
    let mut files = Vec::new();
    for entry in fs::read_dir(directory).expect("read a directory of docs") {
        let path = entry.expect("entry of a directory of docs").path();
        let name = path.to_str().expect("UTF-8 path").replace('\\', "/");
        if path.is_dir() {
            files.extend(markdown_files(&name));
        } else if path.extension().is_some_and(|extension| extension == "md") {
            files.push(name);
        }
    }
    files.sort();
    files
}

/// Of 231 samples in eight guides, 170 did not compile when somebody first tried
/// (asupersync-bi2462.256). A guide is compiled, or this file says why it is not.
#[test]
fn the_rust_samples_of_every_guide_are_compiled_or_have_a_reason() {
    // A guide that a crate without the test-only API compiles needs no look at its names.
    let mut guides: BTreeMap<String, bool> = BTreeMap::new();
    let mut gaps = Vec::new();
    for GuideCrate {
        path,
        sees_test_api,
        features,
    } in guide_crates()
    {
        let source = fs::read_to_string(&path).expect("read a crate that compiles guides");
        let of_this_crate = compiled_guides(&source);
        assert!(!of_this_crate.is_empty(), "{path} compiles no guide");
        for (document, for_test_api) in of_this_crate {
            let markdown = fs::read_to_string(&document).unwrap_or_default();
            let unnamed = unnamed_features(&markdown, &features);
            gaps.extend(unnamed.iter().map(|feature| {
                format!("{document}: say above the first sample that it needs `{feature}`")
            }));
            let needs_public_names = sees_test_api && !for_test_api;
            let known = guides.entry(document).or_insert(needs_public_names);
            *known &= needs_public_names;
        }
    }

    let mut documents = markdown_files("docs");
    documents.extend(["README.md", "TESTING.md", "TESTING_FOR_AGENTS.md"].map(String::from));
    let mut unused: BTreeSet<&str> = UNCOMPILED_DOCUMENTS.iter().map(|(path, _)| *path).collect();
    let (mut samples, mut blocks) = (0, 0);
    for document in &documents {
        let markdown = fs::read_to_string(document).expect("read a document");
        if let Some(needs_public_names) = guides.remove(document) {
            let (found, compiled) = guide_gaps(&markdown, needs_public_names);
            println!("{document}: {compiled} samples compiled");
            samples += compiled;
            let unproven = unproven_replacements(&markdown);
            let found = found.iter().chain(&unproven);
            gaps.extend(found.map(|gap| format!("{document} {gap}")));
            continue;
        }
        let reason = UNCOMPILED_DOCUMENTS
            .iter()
            .find(|(path, _)| document.starts_with(path));
        let rust = fences(&markdown)
            .iter()
            .filter(|fence| fence.has("rust"))
            .count();
        if rust == 0 {
            if reason.is_none() {
                let unproven = unproven_replacements(&markdown);
                gaps.extend(unproven.iter().map(|gap| format!("{document} {gap}")));
            }
            continue;
        }
        blocks += rust;
        if let Some((path, why)) = reason {
            println!("{document}: {rust} blocks not compiled: {why}");
            unused.remove(path);
        } else {
            gaps.push(format!(
                "{document}: nothing compiles its {rust} Rust blocks; include it in a crate of \
                 guide_crates(), or give the reason in UNCOMPILED_DOCUMENTS"
            ));
        }
    }
    println!("{samples} samples compiled, {blocks} blocks not compiled for a reason");
    gaps.extend(guides.keys().map(|gone| format!("{gone} does not exist")));
    gaps.extend(
        unused
            .iter()
            .map(|path| format!("{path}: no uncompiled Rust there")),
    );
    assert!(gaps.is_empty(), "{}", gaps.join("\n"));
}

#[test]
fn a_replacement_that_no_sample_uses_is_found() {
    let table = "| Tokio | Asupersync | Notes |\n|---|---|---|\n\
                 | `old()` | `io::open(p)` or `go!(\\|c\\| c)` | `other()` |\n";
    let missing = ["io", "open", "go"].map(|name| format!("line 3: no sample uses `{name}`"));
    assert_eq!(unproven_replacements(table), missing);

    let code = "use io::open;\ngo!(open(1));";
    let proven = format!("{table}\n```rust,no_run\n{code}\n```\n");
    assert_eq!(unproven_replacements(&proven), [""; 0]);
    let ignored = format!("{table}\n```rust,ignore\n{code}\n```\n");
    assert_eq!(unproven_replacements(&ignored), missing);
    let not_rust = format!("{table}\n```text\n{code}\n```\n");
    assert_eq!(unproven_replacements(&not_rust), missing);

    // A status table promises nothing, and a table in a block is an example.
    let status = table.replace("Notes", "Status");
    assert_eq!(unproven_replacements(&status), [""; 0]);
    let quoted = format!("```text\n{table}```\n");
    assert_eq!(unproven_replacements(&quoted), [""; 0]);
}

#[test]
fn a_guide_whose_samples_are_not_checked_is_found() {
    let block = |label: &str, body: &str| format!("```{label}\n{body}\n```\n");
    let gaps = |text: &str| guide_gaps(text, true);

    let sound = block("rust", "fn main() {}");
    assert_eq!(gaps(&sound), (vec![], 1));
    assert_eq!(gaps(&block("text", "not Rust")), (vec![], 0));
    assert_eq!(
        gaps("> ```rust,no_run\n> fn main() {}\n> ```\n"),
        (vec![], 1)
    );
    assert_eq!(gaps("````text\n```\n````\n"), (vec![], 0));

    let expect = |text: &str, compiled: usize, what: &str| {
        let (found, count) = gaps(text);
        assert_eq!(count, compiled, "{text}");
        assert!(found.iter().any(|gap| gap.contains(what)), "{found:?}");
    };
    expect(
        &format!("{sound}{}", block("", "$ ls")),
        1,
        "line 4: no label",
    );
    let fragment = block("rust,ignore", "x");
    expect(&format!("{sound}{fragment}"), 1, "a reason and a bead");
    expect(&fragment, 0, "not one sample");
    let reason = "<!-- A fragment (asupersync-bi2462.238). -->";
    let explained = format!("{sound}{reason}\n{fragment}");
    assert_eq!(gaps(&explained), (vec![], 1));

    let test = "#[test]\nfn never_compiled() { no such code }";
    expect(&block("rust", test), 1, "never compiled");
    assert_eq!(gaps(&block("rust,test_harness", test)), (vec![], 1));
    let internal = block("rust", "let cx = Cx::for_testing();");
    expect(&internal, 1, "not in the public API");
    assert_eq!(guide_gaps(&internal, false), (vec![], 1));

    let needed = ["tls", "sqlite"].map(String::from);
    let named_late = format!("Needs `sqlite`.\n{sound}`tls`\n");
    assert_eq!(unnamed_features(&named_late, &needed), ["tls"]);
    assert_eq!(unnamed_features("`tls` and `sqlite`", &needed), [""; 0]);

    let guides = compiled_guides(
        "mod test_internals_guide_doctests {\n    #[doc = include_str!(\"../A.md\")]\n}\n\
         #[doc = include_str!(\"../docs/b.md\")]\n",
    );
    assert!(guides["A.md"]);
    assert!(!guides["docs/b.md"]);
}
