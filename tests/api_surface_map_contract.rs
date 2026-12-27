use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::bytes::BytesCursor;
use asupersync::http::body::Body;
use asupersync::http::h1::server::HostPolicy;
use asupersync::http::h1::{
    BodyKind, Http1Config, Http1StreamingConfig, HttpError, IncomingBody, IncomingBodyWriter,
    IncomingRequestBody, IncomingRequestBodyWriter, RequestHead, StreamingRequest,
    StreamingServerRequest,
};
use asupersync::record::TaskRecord;
use asupersync::types::CxInner;
use parking_lot::RwLock;

const ARTIFACT: &str = "artifacts/api_surface_map_v1.json";
const GENERATOR: &str = "scripts/generate_api_surface_map.py";
const CONFIG: &str = "scripts/api_surface_map_config_v1.json";
const EXAMPLES: &str = "examples/metadata.json";
const SOURCE: &str = "src/lib.rs";
const README: &str = "README.md";
const AGENTS: &str = "AGENTS.md";

fn repo_path(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn read(path: &str) -> String {
    fs::read_to_string(repo_path(path)).unwrap_or_else(|err| panic!("failed to read {path}: {err}"))
}

fn root_export_names_from_source(source: &str) -> BTreeSet<String> {
    let lines: Vec<&str> = source.lines().collect();
    let mut names = BTreeSet::new();
    let mut index = 0;
    let mut brace_depth = 0_i32;

    while index < lines.len() {
        if brace_depth > 0 {
            brace_depth += brace_delta(lines[index]);
            index += 1;
            continue;
        }

        let trimmed = lines[index].trim();
        if let Some(rest) = trimmed.strip_prefix("pub mod ") {
            let name = rest
                .trim_end_matches(';')
                .trim_end_matches('{')
                .trim()
                .to_string();
            names.insert(name);
            brace_depth += brace_delta(trimmed);
        } else if let Some(rest) = trimmed.strip_prefix("pub use ") {
            let mut use_lines = vec![rest.trim().to_string()];
            while !use_lines
                .last()
                .expect("use_lines is nonempty")
                .contains(';')
                && index + 1 < lines.len()
            {
                index += 1;
                use_lines.push(lines[index].trim().to_string());
            }
            for export in expand_pub_use(&use_lines.join(" ")) {
                names.insert(export);
            }
        } else {
            brace_depth += brace_delta(trimmed);
        }
        index += 1;
    }

    names
}

fn brace_delta(line: &str) -> i32 {
    let opens = line.matches('{').count();
    let closes = line.matches('}').count();

    if opens >= closes {
        i32::try_from(opens - closes).expect("brace delta must fit in i32")
    } else {
        -i32::try_from(closes - opens).expect("brace delta must fit in i32")
    }
}

fn expand_pub_use(raw: &str) -> Vec<String> {
    let cleaned = raw.trim().trim_end_matches(';').trim();
    if let Some((prefix, rest)) = cleaned.split_once("::{") {
        let names = rest.rsplit_once('}').map_or(rest, |(names, _)| names);
        return names
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(|name| format!("{prefix}::{name}"))
            .collect();
    }
    vec![cleaned.to_string()]
}

fn root_export_names_from_artifact(artifact: &Value) -> BTreeSet<String> {
    artifact["root_exports"]
        .as_array()
        .expect("root_exports must be an array")
        .iter()
        .map(|entry| {
            entry["name"]
                .as_str()
                .expect("root export name must be a string")
                .to_string()
        })
        .collect()
}

#[test]
fn api_surface_map_schema_and_size_are_stable() {
    let raw = read(ARTIFACT);
    assert!(
        raw.len() < 300 * 1024,
        "api surface map must stay under 300KB; got {} bytes",
        raw.len()
    );

    let artifact: Value = serde_json::from_str(&raw).expect("artifact must be valid JSON");
    assert_eq!(artifact["schema_version"], "api-surface-map-v1");
    assert_eq!(
        artifact["generated_by"],
        "scripts/generate_api_surface_map.py"
    );
    assert!(
        artifact["generation"]["command"]
            .as_str()
            .expect("generation command must be present")
            .contains("rch exec --"),
        "documented generator command must be RCH-wrapped"
    );
}

#[test]
fn api_surface_map_tracks_root_public_exports() {
    let source = read(SOURCE);
    let raw = read(ARTIFACT);
    let artifact: Value = serde_json::from_str(&raw).expect("artifact must be valid JSON");

    let from_source = root_export_names_from_source(&source);
    let from_artifact = root_export_names_from_artifact(&artifact);
    assert_eq!(
        from_source, from_artifact,
        "root public export drift requires regenerating {ARTIFACT}"
    );

    for entry in artifact["root_exports"]
        .as_array()
        .expect("root_exports must be an array")
    {
        assert!(
            entry["line"].as_u64().is_some(),
            "entry missing line: {entry}"
        );
        assert!(
            matches!(entry["kind"].as_str(), Some("module" | "reexport")),
            "entry has invalid kind: {entry}"
        );
        assert!(
            matches!(
                entry["stability"].as_str(),
                Some("core" | "preview" | "native-only" | "feature-gated" | "test-internals")
            ),
            "entry has invalid stability class: {entry}"
        );
    }
}

#[test]
fn api_surface_entry_points_are_actionable() {
    let raw = read(ARTIFACT);
    let artifact: Value = serde_json::from_str(&raw).expect("artifact must be valid JSON");
    let entry_points = artifact["entry_points"]
        .as_array()
        .expect("entry_points must be an array");
    assert!(
        entry_points.len() >= 10,
        "entry_points must cover at least 10 use cases"
    );

    let examples: Value = serde_json::from_str(&read(EXAMPLES)).expect("the index is JSON");
    let examples = examples["examples"].as_array().expect("examples");

    let mut seen = BTreeSet::new();
    for entry in entry_points {
        let use_case = entry["use_case"]
            .as_str()
            .expect("entry point use_case must be a string");
        assert!(seen.insert(use_case), "duplicate use_case {use_case}");
        assert!(
            !entry["symbol"].as_str().unwrap_or_default().is_empty(),
            "entry point symbol missing for {use_case}"
        );
        let example_path = entry["example"]["path"]
            .as_str()
            .expect("entry point example path must be present");
        assert!(
            repo_path(example_path).exists(),
            "entry point {use_case} points at missing example {example_path}"
        );
        assert_eq!(
            entry["example"]["exists"], true,
            "entry point {use_case} must record existing example"
        );
        if example_path.starts_with("examples/") {
            let example = examples
                .iter()
                .find(|example| example["file"] == example_path)
                .unwrap_or_else(|| panic!("{EXAMPLES} has no {example_path}"));
            assert_eq!(
                entry["example"]["command"], example["run_command"],
                "{ARTIFACT} and {EXAMPLES} start {example_path} alike"
            );
        }
    }

    let route_entry = entry_points
        .iter()
        .find(|entry| entry["use_case"] == "web_router_routes")
        .expect("web router route introspection must be a curated entry point");
    assert_eq!(
        route_entry["symbol"],
        "web::Router::routes + web::RouteInfo"
    );
    assert_eq!(
        route_entry["example"]["path"],
        "tests/web_router_dump_format.rs"
    );
}

/// The map that the generator writes for `config`, or why it refuses.
fn generate(config: &Path) -> Result<Value, String> {
    let folder = tempfile::tempdir().expect("a folder for the map");
    let map = folder.path().join("map.json");
    let ran = Command::new("python3")
        .arg(repo_path(GENERATOR))
        .arg("--config")
        .arg(config)
        .arg("--output")
        .arg(&map)
        .output()
        .expect("python3 starts");
    if !ran.status.success() {
        return Err(String::from_utf8_lossy(&ran.stderr).into_owned());
    }
    let map = fs::read_to_string(map).expect("the generator wrote the map");
    Ok(serde_json::from_str(&map).expect("the map is JSON"))
}

/// Most commits move lines and some reword a sentence, so these two may be older in the committed
/// map. docs/release_checklist.md renews them.
fn without_lines_and_sentences(mut map: Value) -> Value {
    for list in ["root_exports", "modules"] {
        for export in map[list].as_array_mut().expect("a list of exports") {
            let export = export.as_object_mut().expect("an export");
            export.remove("line");
            export.remove("doc");
        }
    }
    map
}

#[test]
fn the_committed_map_is_what_the_generator_writes_today() {
    let today = generate(&repo_path(CONFIG)).unwrap_or_else(|refusal| panic!("{refusal}"));
    let undocumented: Vec<_> = today["root_exports"]
        .as_array()
        .expect("root_exports must be an array")
        .iter()
        .filter(|export| export["doc"] == "")
        .map(|export| &export["name"])
        .collect();
    assert!(
        undocumented.is_empty(),
        "no sentence of documentation found for {undocumented:?}"
    );

    let committed: Value = serde_json::from_str(&read(ARTIFACT)).expect("artifact must be JSON");
    let (committed, today) = (
        without_lines_and_sentences(committed),
        without_lines_and_sentences(today),
    );
    for part in ["entry_points", "root_exports", "modules"] {
        let known: BTreeSet<_> = committed[part]
            .as_array()
            .expect("a list")
            .iter()
            .map(Value::to_string)
            .collect();
        let new: Vec<_> = today[part]
            .as_array()
            .expect("a list")
            .iter()
            .filter(|row| !known.contains(&row.to_string()))
            .collect();
        assert!(
            new.is_empty(),
            "run `python3 {GENERATOR}`; {ARTIFACT} lacks in {part}: {new:#?}"
        );
    }
    assert!(
        committed == today,
        "run `python3 {GENERATOR}`; {ARTIFACT} has something that is gone"
    );
}

/// Controls: entry points that a reader could not run, or that would not show what they promise.
#[test]
fn the_generator_refuses_an_entry_point_that_does_not_run() {
    let config: Value = serde_json::from_str(&read(CONFIG)).expect("the configuration is JSON");
    let folder = tempfile::tempdir().expect("a folder for the configuration");
    let planted = folder.path().join("config.json");
    for (field, value, reason) in [
        (
            // The map listed this file; no `mod` names it, so nothing ever compiled it.
            "example_path",
            json!("src/real_raptorq_scheduler_e2e_tests.rs"),
            "is neither an example nor an integration test",
        ),
        (
            "example_path",
            json!("tests/conformance/mod.rs"),
            "is neither an example nor an integration test",
        ),
        (
            "example_path",
            json!("examples/no_such_example.rs"),
            "does not exist",
        ),
        ("symbol", json!("channel::NoSuchSymbol"), "does not name"),
        ("features", json!(["no-such-feature"]), "has no feature"),
    ] {
        let mut config = config.clone();
        config["entry_points"][0][field] = value;
        fs::write(&planted, config.to_string()).expect("write the configuration");
        let refusal = generate(&planted).expect_err("the generator refuses the entry point");
        assert!(refusal.contains(reason), "{field}: {refusal}");
    }
}

#[test]
fn api_surface_map_is_discoverable_from_docs() {
    let readme = read(README);
    let agents = read(AGENTS);
    assert!(
        readme.contains(ARTIFACT),
        "README must link the API surface map artifact"
    );
    assert!(
        agents.contains(ARTIFACT),
        "AGENTS.md must link the API surface map artifact"
    );
}

#[test]
fn v0_4_3_source_compatibility_shapes_remain_available() {
    let config = Http1Config {
        max_headers_size: 64 * 1024,
        max_body_size: 16 * 1024 * 1024,
        keep_alive: true,
        max_requests_per_connection: Some(1000),
        idle_timeout: Some(Duration::from_secs(60)),
        allowed_hosts: HostPolicy::RejectUnknown,
        request_timeout: None,
        request_timeout_header_cap: None,
        request_drain_grace: Duration::from_millis(500),
    };
    assert!(config.keep_alive);

    fn assert_legacy_body<B: Body<Data = BytesCursor, Error = HttpError>>() {}
    assert_legacy_body::<IncomingBody>();

    fn typecheck_legacy_http(cx: &Cx, head: RequestHead) -> (IncomingBodyWriter, StreamingRequest) {
        let (writer, body) = IncomingBody::channel(cx, head.body_kind());
        (writer, StreamingRequest { head, body })
    }
    let _ = typecheck_legacy_http as fn(&Cx, RequestHead) -> (IncomingBodyWriter, StreamingRequest);

    fn typecheck_legacy_task_context(record: &mut TaskRecord, inner: Arc<RwLock<CxInner>>, cx: Cx) {
        record.cx_inner = Some(Arc::clone(&inner));
        record.cx = Some(cx.clone());
        record.set_cx_inner(inner);
        record.set_cx(cx);

        let linked = record.cx_inner.as_ref().expect("legacy public CxInner");
        let mut linked = linked.write();
        linked.cancel_requested = true;
        linked.fast_cancel = Arc::new(std::sync::atomic::AtomicBool::new(true));
    }
    let _ = typecheck_legacy_task_context as fn(&mut TaskRecord, Arc<RwLock<CxInner>>, Cx);
}

#[test]
fn hardened_http_streaming_api_is_additive() {
    let config = Http1StreamingConfig::from(Http1Config::default())
        .incoming_body_queue(4, 64 * 1024)
        .unread_body_drain(4, 64 * 1024, Duration::from_millis(250));
    assert_eq!(config.incoming_body_frame_capacity, 4);

    fn typecheck_typed_http(
        cx: &Cx,
        head: RequestHead,
    ) -> (IncomingRequestBodyWriter, StreamingServerRequest) {
        let (writer, body) =
            IncomingRequestBody::channel_with_limits(cx, BodyKind::ContentLength(0), 4, 64 * 1024);
        (writer, StreamingServerRequest::new(head, body))
    }
    let _ = typecheck_typed_http
        as fn(&Cx, RequestHead) -> (IncomingRequestBodyWriter, StreamingServerRequest);
}
