//! `asupersync trace`, `lab`, `conformance`, `doctor` and `remote`.

use crate::GAP;
use crate::cli_contrast::{
    Answer, Ask, Place, Row, fixed, fixture, known_gap, row, worker_that_fails_once,
};
use asupersync::cli::doctor::{
    DOCTOR_EVIDENCE_SCHEMA_VERSION, DoctorEvidenceBundle, RuntimeArtifact,
    core_diagnostics_report_bundle,
};
use asupersync::observability::{TaskConsoleWireSnapshot, TaskSummaryWire};
use asupersync::tls::{Certificate, CertificatePin};
use asupersync::trace::file::{TRACE_MAGIC, write_trace};
use asupersync::trace::replay::{CompactTaskId, ReplayEvent, TraceMetadata};
use asupersync::types::Time;
use serde_json::json;

const TASK: CompactTaskId = CompactTaskId(7);

pub fn events() -> Vec<ReplayEvent> {
    vec![
        ReplayEvent::TaskScheduled {
            task: TASK,
            at_tick: 1,
        },
        ReplayEvent::TimeAdvanced {
            from_nanos: 0,
            to_nanos: 1_000,
        },
        ReplayEvent::TaskCompleted {
            task: TASK,
            outcome: 0,
        },
    ]
}

pub fn trace(place: &Place, name: &str, events: &[ReplayEvent]) {
    let metadata = TraceMetadata::new(42);
    write_trace(place.path(name), &metadata, events).expect("write a trace");
}

/// The broken trace lacks its last event.
pub fn shorter_trace(place: &Place) {
    let kept = if place.broken { 2 } else { 3 };
    trace(place, "run.trace", &events()[..kept]);
}

/// The broken second trace has another event in the middle.
pub fn two_traces(place: &Place) {
    trace(place, "a.trace", &events());
    let mut other = events();
    if place.broken {
        other[1] = ReplayEvent::TaskYielded { task: TASK };
    }
    trace(place, "b.trace", &other);
}

/// One bit of the last event is another one.
fn damaged_trace(place: &Place) {
    trace(place, "run.trace", &events());
    if place.broken {
        let mut bytes = std::fs::read(place.path("run.trace")).expect("read the trace");
        *bytes.last_mut().expect("a trace has bytes") ^= 1;
        place.write("run.trace", bytes);
    }
}

fn cut_trace(place: &Place) {
    trace(place, "run.trace", &events());
    cut(place, "run.trace");
}

/// The broken file lacks its last three bytes.
pub fn cut(place: &Place, name: &str) {
    if place.broken {
        let bytes = std::fs::read(place.path(name)).expect("read the file");
        place.write(name, &bytes[..bytes.len() - 3]);
    }
}

/// As a version before 0.3 wrote it: container version 2, no digests, not compressed.
fn old_trace(place: &Place) {
    let metadata = rmp_serde::to_vec(&TraceMetadata::new(42)).expect("encode the metadata");
    let length = |bytes: &[u8]| u32::try_from(bytes.len()).expect("a length").to_le_bytes();
    let mut trace = TRACE_MAGIC.to_vec();
    trace.extend(2_u16.to_le_bytes());
    trace.extend([0; 3]); // no flags, no compression
    trace.extend(length(&metadata));
    trace.extend(metadata);
    trace.extend(3_u64.to_le_bytes());
    for event in events() {
        let event = rmp_serde::to_vec(&event).expect("encode an event");
        trace.extend(length(&event));
        trace.extend(event);
    }
    place.write("run.trace", trace);
    cut(place, "run.trace");
}

pub const TRACE: &[Row] = &[
    row(
        "trace info",
        "an event is missing",
        Ask::Files(shorter_trace, "run.trace"),
        [0, 0],
        "/event_count",
        ["3", "2"],
    ),
    row(
        "trace events",
        "an event is missing",
        Ask::Files(shorter_trace, "run.trace"),
        [0, 0],
        "/2/index",
        ["2", "-"],
    ),
    row(
        "trace verify",
        "one bit is another one",
        Ask::Files(damaged_trace, "run.trace"),
        [0, 10],
        "/valid",
        ["true", "false"],
    ),
    row(
        "trace diff",
        "the second trace has another event",
        Ask::Files(two_traces, "a.trace b.trace"),
        [0, 13],
        "/diverged",
        ["false", "true"],
    ),
    row(
        "trace compress",
        "one bit is another one",
        Ask::Files(damaged_trace, "run.trace small.trace"),
        [0, 2],
        "!/type",
        ["-", "checksum_mismatch"],
    ),
    row(
        "trace migrate",
        "the end of the file is missing",
        Ask::Files(old_trace, "run.trace new.trace"),
        [0, 2],
        "!/type",
        ["-", "truncated_trace"],
    ),
    row(
        "trace recover",
        "the end of the file is missing",
        Ask::Files(cut_trace, "run.trace --max-events 10"),
        [0, 5],
        "/status/kind",
        ["complete", "partial"],
    ),
    row(
        "trace export",
        "one bit is another one",
        Ask::Files(damaged_trace, "run.trace"),
        [0, 2],
        "!/type",
        ["-", "checksum_mismatch"],
    ),
];

/// The healthy supervisor may restart its worker once, the broken one never.
fn scenario(place: &Place) {
    place.write(
        "scenario.yaml",
        worker_that_fails_once(u8::from(!place.broken)),
    );
}

pub const LAB: &[Row] = &[
    row(
        "lab run",
        "the worker is never restarted",
        Ask::Files(scenario, "scenario.yaml"),
        [0, 10],
        "/passed",
        ["true", "false"],
    ),
    row(
        "lab validate",
        "a lab without a worker",
        Ask::Files(
            |place| {
                let scenario = |workers| {
                    format!("schema_version: 1\nid: small\nlab: {{worker_count: {workers}}}\n")
                };
                place.plant("scenario.yaml", scenario(1), scenario(0));
            },
            "scenario.yaml",
        ),
        [0, 1],
        "/valid",
        ["true", "false"],
    ),
    // Replaying is about the same run again, so the exit code stays 0. The verdict is a field.
    known_gap(
        GAP,
        row(
            "lab replay",
            "the worker is never restarted",
            Ask::Files(scenario, "scenario.yaml"),
            [0, 0],
            "/passed",
            ["true", "false"],
        ),
    ),
    row(
        "lab explore",
        "the worker is never restarted",
        Ask::Files(scenario, "scenario.yaml --seeds 3"),
        [0, 10],
        "/failed",
        ["0", "3"],
    ),
    row(
        "lab differential",
        "the program under test leaves the loser of a race running",
        Ask::Steps(|place| {
            place.ask(if place.broken {
                "--profile calibration --scenario calibration.combinator.loser_not_drained \
                 --out-dir out"
            } else {
                "--scenario phase1.combinator.race.one_loser --out-dir out"
            })
        }),
        [0, 0],
        "/scenarios/0/observed_provisional_class",
        ["*", "*"],
    ),
    fixed("lab differential-profile-manifest", "", "schema_version"),
    row(
        "conformance matrix",
        "a requirement without a test",
        Ask::Files(
            |place| {
                let source = |attribute| format!("{attribute}\nfn the_first_rule() {{}}\n");
                place.plant(
                    "tests/rules.rs",
                    source("#[conformance(spec = \"1.1\", requirement = \"the first rule\")]"),
                    source("#[test]"),
                );
                let rule = json!({
                    "section": "1.1", "description": "the first rule",
                    "category": null, "priority": 1,
                });
                place.write("rules.json", json!([rule]).to_string());
            },
            "--root . --requirements rules.json --fail-on-missing",
        ),
        [0, 10],
        "/missing_sections",
        ["[]", "[\"1.1\"]"],
    ),
];

/// Has a scope, cancellation and a two-phase send. The commands read it, nothing compiles it.
const GOOD_SOURCE: &str = "\
use asupersync::channel::mpsc::Sender;
use asupersync::cx::{Cx, Scope};
use asupersync::types::CancelReason;

pub async fn send_one(cx: &Cx, _scope: &Scope<'_>, sender: &Sender<u32>) -> Option<CancelReason> {
    match sender.reserve(cx).await {
        Ok(permit) => {
            permit.send(1);
            None
        }
        Err(_) => cx.cancel_reason(),
    }
}
";

/// Uses nothing of the runtime.
const PLAIN_SOURCE: &str = "pub fn answer() -> u32 {\n    42\n}\n";

/// `[workspace]` keeps Cargo from looking for one above the folder.
const MANIFEST: &str = "\
[package]
name = \"sample\"
version = \"0.1.0\"
edition = \"2024\"

[workspace]
";

fn package(place: &Place) {
    place.write("Cargo.toml", MANIFEST);
    place.plant("src/lib.rs", GOOD_SOURCE, PLAIN_SOURCE);
}

fn unreadable_package(place: &Place) {
    place.plant("Cargo.toml", MANIFEST, "[package\nname = \"sample\"\n");
    place.write("src/lib.rs", GOOD_SOURCE);
}

fn bundle(place: &Place) {
    let outcome = if place.broken { "failed" } else { "success" };
    let content = json!({
        "correlation_id": "corr-1", "scenario_id": "smoke", "seed": "7",
        "outcome_class": outcome, "summary": "the run ended",
    });
    let bundle = DoctorEvidenceBundle {
        schema_version: DOCTOR_EVIDENCE_SCHEMA_VERSION.to_owned(),
        bundle_id: "bundle-1".to_owned(),
        run_id: "run-1".to_owned(),
        source_profile: "contrast".to_owned(),
        generated_by: "cli_contrast_e2e".to_owned(),
        artifacts: vec![RuntimeArtifact {
            artifact_id: "log-1".to_owned(),
            artifact_type: "structured_log".to_owned(),
            source_path: "logs/run.json".to_owned(),
            replay_pointer: "asupersync lab run".to_owned(),
            content: content.to_string(),
        }],
    };
    let bundle = serde_json::to_string(&bundle).expect("encode the bundle");
    place.write("bundle.json", bundle);
}

/// The source of a function that takes two locks of the runtime in this order.
fn locks(first: &str, second: &str) -> String {
    format!(
        "pub fn both(state: &State) {{\n    \
         let first = state.{first}.lock();\n    \
         let second = state.{second}.lock();\n    \
         drop((first, second));\n}}\n"
    )
}

pub const DOCTOR: &[Row] = &[
    row(
        "doctor scan",
        "the source uses nothing of the runtime",
        Ask::Files(package, "--root ."),
        [0, 0],
        "/capability_edges",
        ["*", "[]"],
    ),
    row(
        "doctor scan-workspace",
        "the manifest is no TOML",
        Ask::Files(unreadable_package, "--root ."),
        [0, 2],
        "!/type",
        ["-", "doctor_scan_error"],
    ),
    row(
        "doctor analyze-invariants",
        "no scope, no cancellation, no obligation",
        Ask::Files(package, "--root ."),
        [0, 0],
        "/finding_count",
        ["0", "*"],
    ),
    row(
        "doctor analyze-lock-contention",
        "tasks are locked before regions",
        Ask::Files(
            |place| {
                place.write("Cargo.toml", MANIFEST);
                let source = [locks("regions", "tasks"), locks("tasks", "regions")];
                place.plant("src/lib.rs", &source[0], &source[1]);
            },
            "--root .",
        ),
        [0, 0],
        "/violation_count",
        ["0", "1"],
    ),
    row(
        "doctor wasm-dependency-audit",
        "a dependency named tokio",
        Ask::Files(
            |place| {
                let name = if place.broken { "tokio" } else { "small" };
                let manifest =
                    format!("{MANIFEST}\n[dependencies]\n{name} = {{ path = \"dependency\" }}\n");
                place.write("Cargo.toml", manifest);
                place.write("src/lib.rs", PLAIN_SOURCE);
                let dependency = MANIFEST.replace("sample", name);
                let dependency = dependency.replace("\n[workspace]\n", "");
                place.write("dependency/Cargo.toml", dependency);
                place.write("dependency/src/lib.rs", PLAIN_SOURCE);
            },
            "--root .",
        ),
        [0, 10],
        "/forbidden_hits/0/crate_name",
        ["-", "tokio"],
    ),
    row(
        "doctor explain",
        "the run of the bundle failed",
        Ask::Files(bundle, "--bundle bundle.json"),
        [0, 0],
        "/analysis/finding_count",
        ["0", "*"],
    ),
    row(
        "doctor report",
        "the manifest is no TOML",
        Ask::Files(unreadable_package, "--root ."),
        [0, 0],
        "/report/summary/status",
        ["healthy", "failed"],
    ),
    row(
        "doctor task-console-view",
        "a snapshot of another schema",
        Ask::Files(
            |place| {
                let summary = TaskSummaryWire {
                    total_tasks: 0,
                    created: 0,
                    running: 0,
                    cancelling: 0,
                    completed: 0,
                    stuck_count: 0,
                    by_region: Vec::new(),
                };
                let view = TaskConsoleWireSnapshot::new(Time::from_nanos(1), summary, Vec::new());
                let mut view = serde_json::to_value(view).expect("encode the snapshot");
                if place.broken {
                    view["schema_version"] = json!("another-schema");
                }
                place.write("snapshot.json", view.to_string());
            },
            "--snapshot snapshot.json",
        ),
        [0, 1],
        "!/type",
        ["-", "doctor_task_console_schema_error"],
    ),
    row(
        "doctor franken-export",
        "the report has no evidence",
        Ask::Files(
            |place| {
                let report = &core_diagnostics_report_bundle().fixtures[0].report;
                let mut report = serde_json::to_value(report).expect("encode the report");
                if place.broken {
                    report["evidence"] = json!([]);
                }
                place.write("report.json", report.to_string());
            },
            "--report report.json --out-dir out",
        ),
        [0, 1],
        "!/type",
        ["-", "doctor_export_error"],
    ),
    row(
        "doctor package-cli",
        "the program is empty",
        Ask::Files(
            |place| place.plant("tool", "a program", ""),
            "--source-binary tool --out-dir out",
        ),
        [0, 1],
        "!/type",
        ["-", "doctor_package_error"],
    ),
    fixture("doctor validate-fixture", ""),
    fixture("doctor report-export", "--out-dir out"),
    fixture("doctor evidence-timeline-smoke", ""),
    fixture("doctor scenario-coverage-pack-smoke", ""),
    fixture("doctor stress-soak-smoke", ""),
    fixture("doctor swarm-status", ""),
    fixed("doctor recipe-list", "", "contract_version"),
    fixed("doctor operator-model", "", "contract_version"),
    fixed("doctor screen-contracts", "", "contract_version"),
    fixed("doctor logging-contract", "", "contract_version"),
    fixed("doctor remediation-contract", "", "contract_version"),
    fixed("doctor report-contract", "", "contract_version"),
    fixed("doctor evidence-timeline-contract", "", "contract_version"),
    fixed(
        "doctor scenario-coverage-pack-contract",
        "",
        "contract_version",
    ),
    fixed("doctor stress-soak-contract", "", "contract_version"),
];

const CERTIFICATE: &str = include_str!("../fixtures/tls/server.crt");
const KEY: &str = include_str!("../fixtures/tls/server.key");
const NODE: &str = "contrast-node";

/// The pin of the key of the test certificate.
fn pin() -> String {
    let certificates = Certificate::from_pem(CERTIFICATE.as_bytes()).expect("a certificate");
    let pin = CertificatePin::compute_spki_sha256(&certificates[0]).expect("a pin");
    pin.to_base64()
}

/// Starts `remote serve`, which allows the node with this pin.
fn remote_service(place: &Place, pin: &str) -> Result<String, Answer> {
    place.write("tls.crt", CERTIFICATE);
    place.secret("tls.key", KEY);
    let [certificate, key] = [place.arg("tls.crt"), place.arg("tls.key")];
    let config = format!(
        "schema_version = 2\n\
         protocol = \"3.0\"\n\
         listen = \"127.0.0.1:0\"\n\
         listen_scope = \"loopback_only\"\n\
         server_certificate_chain = \"{certificate}\"\n\
         server_private_key = \"{key}\"\n\
         client_ca_bundle = \"{certificate}\"\n\
         max_frame_bytes = 65536\n\
         max_connections = 1\n\
         tls_handshake_timeout_ms = 2000\n\
         initial_frame_timeout_ms = 2000\n\
         drain_timeout_ms = 5000\n\
         idempotency_retention_ms = 30000\n\
         max_idempotency_records_per_peer = 32\n\n\
         [[peers]]\n\
         node_id = \"{NODE}\"\n\
         spki_sha256 = [\"{pin}\"]\n\
         computations = [\"asupersync.remote.echo.v1\"]\n"
    );
    place.write("service.toml", config);
    let mut serve = place.program("asupersync");
    serve.args(["--format", "stream-json", "--config", "service.toml"]);
    serve.args(["remote", "serve"]);
    place.serve(&mut serve, "\"listen\":\"", &['"'])
}

fn remote_probe(place: &Place) -> Answer {
    let address = match remote_service(place, &pin()) {
        Ok(address) => address,
        Err(answer) => return answer,
    };
    // The key of another server than the one that answers.
    let expected = if place.broken {
        format!("{}=", "A".repeat(43))
    } else {
        pin()
    };
    let [certificate, key] = [place.arg("tls.crt"), place.arg("tls.key")];
    let config = format!(
        "schema_version = 1\n\
         protocol = \"3.0\"\n\
         bootstrap_endpoints = [\"{address}\"]\n\
         server_name = \"localhost\"\n\
         server_ca_bundle = \"{certificate}\"\n\
         client_certificate_chain = \"{certificate}\"\n\
         client_private_key = \"{key}\"\n\
         server_spki_sha256 = [\"{expected}\"]\n\
         origin_node = \"{NODE}\"\n\
         max_frame_bytes = 65536\n\
         connect_timeout_ms = 2000\n\
         tls_handshake_timeout_ms = 5000\n\
         attempt_timeout_ms = 10000\n\
         completion_timeout_ms = 10000\n\
         max_attempts = 1\n\
         initial_backoff_ms = 1\n\
         max_backoff_ms = 10\n\
         lease_ms = 10000\n\
         full_jitter = false\n\
         tcp_nodelay = true\n"
    );
    place.write("probe.toml", config);
    let mut probe = place.program("asupersync");
    probe.args(["--format", "stream-json", "--config", "probe.toml"]);
    probe.args(["remote", "probe", "--payload", "contrast"]);
    place.run(&mut probe)
}

pub const REMOTE: &[Row] = &[
    row(
        "remote serve",
        "the pin of the peer is none",
        Ask::Steps(|place| {
            let pin = if place.broken {
                "short".to_owned()
            } else {
                pin()
            };
            match remote_service(place, &pin) {
                Ok(_) => place.stop_service(),
                Err(answer) => answer,
            }
        }),
        [0, 1],
        "/0/event",
        ["remote_service_ready", "-"],
    ),
    row(
        "remote probe",
        "the server has another key than the pinned one",
        Ask::Steps(remote_probe),
        [0, 2],
        "!/type",
        ["-", "remote_probe_tls_failed"],
    ),
];
