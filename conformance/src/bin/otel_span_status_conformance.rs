//! OpenTelemetry Span Status Conformance Runner
//!
//! Drives identical ordered status updates (including repeated and competing
//! updates, description handling, and post-end immutability) on live spans from
//! both `asupersync` (`TestSpan` + OTLP trace export) and the pinned
//! `opentelemetry_sdk` (`SdkTracerProvider` + `InMemorySpanExporter` transformed
//! via `opentelemetry_proto`), ends and exports every span, and compares decoded
//! OTLP/Trace protobuf status fields.

use asupersync::observability::otel::otlp_request_builder::{OTEL_SCOPE_NAME, traces_request};
use asupersync::observability::otel::span_semantics::TestSpan;
use clap::{Arg, Command};
use opentelemetry::trace::{
    Span as _, SpanContext, SpanId, SpanKind, Status, TraceFlags, TraceId, TraceState, Tracer as _,
    TracerProvider as _,
};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::trace::v1::{
    Span as ProtoSpan, status::StatusCode as ProtoStatusCode,
};
use opentelemetry_proto::transform::common::tonic::ResourceAttributesWithSchema;
use opentelemetry_proto::transform::trace::tonic::group_spans_by_resource_and_scope;
use opentelemetry_sdk::Resource as SdkResource;
use opentelemetry_sdk::trace::{InMemorySpanExporterBuilder, SdkTracerProvider};
use prost::Message;
use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const REPLAY_COMMAND: &str = "cargo run --locked --manifest-path conformance/Cargo.toml --bin otel_span_status_conformance -- all";
const COMPILED_FEATURES: &str = "asupersync[metrics,test-internals,tracing-integration,fuzz],opentelemetry_sdk[rt-tokio,trace,metrics,testing],opentelemetry-proto[full]";

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConformanceTestResult {
    Pass,
    Fail { reason: String },
    Unrun { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequirementLevel {
    Must,
    Should,
}

impl RequirementLevel {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Must => "MUST",
            Self::Should => "SHOULD",
        }
    }
}

/// Ordered sequence of live status updates applied to one span before ending,
/// plus optional status updates attempted after `end()` to verify immutability.
#[derive(Clone)]
struct TestSpanInput {
    name: String,
    span_kind: SpanKind,
    start_time: SystemTime,
    end_time: SystemTime,
    status_updates: Vec<Status>,
    post_end_status_updates: Vec<Status>,
    attributes: Vec<(String, String)>,
    events: Vec<TestSpanEvent>,
    trace_id: [u8; 16],
    span_id: [u8; 8],
    parent_span_id: Option<[u8; 8]>,
}

#[derive(Clone)]
struct TestSpanEvent {
    name: String,
    attributes: Vec<(String, String)>,
}

struct SpanStatusTestCase {
    name: &'static str,
    description: &'static str,
    span_inputs: Vec<TestSpanInput>,
    requirement_level: RequirementLevel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExportedSpanStatus {
    name: String,
    code: i32,
    message: String,
}

fn build_revision() -> &'static str {
    option_env!("CONFORMANCE_BUILD_GIT_COMMIT").unwrap_or("unverifiable")
}

fn build_target() -> &'static str {
    option_env!("CONFORMANCE_BUILD_TARGET").unwrap_or("unknown")
}

fn print_provenance_header() {
    println!("Revision: {}", build_revision());
    println!("Target: {}", build_target());
    println!("Features: {COMPILED_FEATURES}");
    println!("Replay Command: {REPLAY_COMMAND}");
    println!();
}

fn main() {
    env_logger::init();

    let matches = Command::new("otel_span_status_conformance")
        .version("0.2.0")
        .about("OpenTelemetry Span Status live differential conformance runner against pinned opentelemetry_sdk")
        .arg(
            Arg::new("test")
                .help("Test to run")
                .value_parser([
                    "basic-status-codes",
                    "status-with-messages",
                    "status-transitions",
                    "error-status-scenarios",
                    "unset-status-default",
                    "status-protobuf-serialization",
                    "report",
                    "all",
                ])
                .default_value("all"),
        )
        .arg(
            Arg::new("verbose")
                .short('v')
                .long("verbose")
                .help("Verbose output")
                .action(clap::ArgAction::SetTrue),
        )
        .get_matches();

    let test_name = matches.get_one::<String>("test").expect("default test");
    let verbose = matches.get_flag("verbose");

    match test_name.as_str() {
        "report" => generate_compliance_report(verbose),
        "all" => run_all_tests(verbose),
        single => {
            let Some(case) = all_test_cases()
                .into_iter()
                .find(|case| case.name == single)
            else {
                eprintln!("Unknown test: {single}");
                std::process::exit(1);
            };
            print_provenance_header();
            let result = run_span_status_conformance_test(&case, verbose);
            let exit_code = exit_code_for_result(&result);
            match &result {
                ConformanceTestResult::Pass => {
                    println!("PASS: {} (live span status reference matched)", case.name);
                }
                ConformanceTestResult::Fail { reason } => {
                    eprintln!("FAIL: {} - {reason}", case.name);
                }
                ConformanceTestResult::Unrun { reason } => {
                    eprintln!("UNRUN: {} - {reason}", case.name);
                }
            }
            std::process::exit(exit_code);
        }
    }
}

fn all_test_cases() -> Vec<SpanStatusTestCase> {
    vec![
        SpanStatusTestCase {
            name: "basic-status-codes",
            description: "Basic live status codes (UNSET, OK, ERROR) match pinned opentelemetry_sdk after end and export",
            requirement_level: RequirementLevel::Must,
            span_inputs: vec![
                span_with_updates("span_unset", vec![Status::Unset], vec![], 1),
                span_with_updates("span_ok", vec![Status::Ok], vec![], 2),
                span_with_updates("span_error", vec![Status::error("Basic error")], vec![], 3),
            ],
        },
        SpanStatusTestCase {
            name: "status-with-messages",
            description: "Error descriptions, long messages, empty descriptions, and Ok clearing prior error description match SDK",
            requirement_level: RequirementLevel::Must,
            span_inputs: vec![
                span_with_updates(
                    "span_error_with_msg",
                    vec![Status::error("Database connection failed")],
                    vec![],
                    10,
                ),
                span_with_updates(
                    "span_error_long_msg",
                    vec![Status::error(
                        "A very long error message that should be preserved in the OTLP protobuf serialization exactly as provided without truncation or modification",
                    )],
                    vec![],
                    11,
                ),
                span_with_updates("span_error_empty_msg", vec![Status::error("")], vec![], 12),
                span_with_updates(
                    "span_error_cleared_by_ok",
                    vec![Status::error("transient error"), Status::Ok],
                    vec![],
                    13,
                ),
            ],
        },
        SpanStatusTestCase {
            name: "status-transitions",
            description: "Repeated and competing live status updates and post-end immutability match pinned opentelemetry_sdk",
            requirement_level: RequirementLevel::Should,
            span_inputs: vec![
                // Competing Error -> Ok: Ok overrides Error and clears description.
                span_with_updates(
                    "error_then_ok",
                    vec![Status::error("initial failure"), Status::Ok],
                    vec![],
                    20,
                ),
                // Competing Ok -> Error: Ok is final per OTel spec.
                span_with_updates(
                    "ok_then_error_ignored",
                    vec![Status::Ok, Status::error("later error must be ignored")],
                    vec![],
                    21,
                ),
                // Competing Ok -> Unset: Ok is final.
                span_with_updates(
                    "ok_then_unset_ignored",
                    vec![Status::Ok, Status::Unset],
                    vec![],
                    22,
                ),
                // Competing Error -> Unset: Unset is ignored.
                span_with_updates(
                    "error_then_unset_ignored",
                    vec![Status::error("sticky error"), Status::Unset],
                    vec![],
                    23,
                ),
                // Repeated Error updating description from empty -> non-empty.
                span_with_updates(
                    "error_empty_then_populated",
                    vec![Status::error(""), Status::error("populated failure detail")],
                    vec![],
                    24,
                ),
                // Repeated Error updating description ("attempt-1" -> "attempt-2").
                span_with_updates(
                    "error_repeated_escalation",
                    vec![Status::error("attempt-1"), Status::error("attempt-2")],
                    vec![],
                    25,
                ),
                // Repeated Ok -> Ok remains Ok with empty message.
                span_with_updates("ok_repeated", vec![Status::Ok, Status::Ok], vec![], 26),
                // Post-end status update must be ignored after end().
                span_with_updates(
                    "post_end_update_ignored",
                    vec![Status::error("ended error")],
                    vec![Status::Ok],
                    27,
                ),
            ],
        },
        SpanStatusTestCase {
            name: "error-status-scenarios",
            description: "Error scenarios and competing retry descriptions match pinned opentelemetry_sdk",
            requirement_level: RequirementLevel::Must,
            span_inputs: vec![
                span_with_updates(
                    "timeout_error",
                    vec![Status::error("Operation timed out")],
                    vec![],
                    30,
                ),
                span_with_updates(
                    "validation_error",
                    vec![Status::error("Invalid input parameters")],
                    vec![],
                    31,
                ),
                span_with_updates(
                    "network_error",
                    vec![Status::error("Network unreachable")],
                    vec![],
                    32,
                ),
                span_with_updates(
                    "auth_retry_error",
                    vec![
                        Status::error("Auth attempt 1 failed"),
                        Status::error("Auth attempt 2 failed"),
                    ],
                    vec![],
                    33,
                ),
            ],
        },
        SpanStatusTestCase {
            name: "unset-status-default",
            description: "Default untouched span and explicit Unset update both export UNSET with empty message",
            requirement_level: RequirementLevel::Must,
            span_inputs: vec![
                span_with_updates("default_untouched", vec![], vec![], 40),
                span_with_updates("explicit_unset", vec![Status::Unset], vec![], 41),
            ],
        },
        SpanStatusTestCase {
            name: "status-protobuf-serialization",
            description: "Decoded wire protobuf status codes and messages match byte-for-byte after live span export",
            requirement_level: RequirementLevel::Must,
            span_inputs: vec![
                span_with_updates("proto_unset", vec![], vec![], 50),
                span_with_updates(
                    "proto_ok",
                    vec![Status::error("cleared"), Status::Ok],
                    vec![],
                    51,
                ),
                span_with_updates(
                    "proto_error",
                    vec![Status::error("Serialization test"), Status::Unset],
                    vec![Status::Ok],
                    52,
                ),
            ],
        },
    ]
}

fn span_with_updates(
    name: &str,
    status_updates: Vec<Status>,
    post_end_status_updates: Vec<Status>,
    span_seq: u8,
) -> TestSpanInput {
    TestSpanInput {
        name: name.to_owned(),
        span_kind: SpanKind::Internal,
        start_time: UNIX_EPOCH + Duration::from_secs(1_640_995_200),
        end_time: UNIX_EPOCH + Duration::from_secs(1_640_995_201),
        status_updates,
        post_end_status_updates,
        attributes: vec![],
        events: vec![],
        trace_id: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        span_id: [1, 2, 3, 4, 5, 6, 7, span_seq.max(1)],
        parent_span_id: None,
    }
}

fn run_all_tests(verbose: bool) {
    println!("=== OpenTelemetry Span Status Conformance Testing ===\n");
    print_provenance_header();

    let test_cases = all_test_cases();
    let total = test_cases.len();
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut unrun = 0usize;

    println!(
        "Running {total} Span Status live differential tests against pinned opentelemetry_sdk\n"
    );

    for test_case in &test_cases {
        print!(
            "  Testing {}: {} ... ",
            test_case.name, test_case.description
        );
        let result = run_span_status_conformance_test(test_case, verbose);

        match &result {
            ConformanceTestResult::Pass => {
                passed += 1;
                println!("PASS");
            }
            ConformanceTestResult::Fail { reason } => {
                failed += 1;
                println!("FAIL");
                println!("    Reason: {reason}");
            }
            ConformanceTestResult::Unrun { reason } => {
                unrun += 1;
                println!("UNRUN");
                println!("    Reason: {reason}");
            }
        }

        eprintln!(
            "{{\"test\":\"{}\",\"status\":\"{}\",\"level\":\"{}\"}}",
            test_case.name,
            match &result {
                ConformanceTestResult::Pass => "PASS",
                ConformanceTestResult::Fail { .. } => "FAIL",
                ConformanceTestResult::Unrun { .. } => "UNRUN",
            },
            test_case.requirement_level.as_str(),
        );
    }

    println!("\n=== Summary ===");
    println!("Total: {total}");
    println!("Passed: {passed}");
    println!("Failed: {failed}");
    println!("Unrun: {unrun}");
    println!(
        "\nUpstream SDK note: pinned opentelemetry_sdk 0.32.1 uses derived PartialOrd (`if status > data.status`), \
         so descending lexicographic Error->Error updates are documented separately in unit tests rather than \
         weakening asupersync's spec-compliant last-Error-description update."
    );
    println!("\n{}", final_status_line(total, failed, unrun));

    let exit_code = exit_code_for_summary(total, failed, unrun);
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

fn generate_compliance_report(verbose: bool) {
    println!("=== OpenTelemetry Span Status Compliance Report ===\n");
    print_provenance_header();

    let test_cases = all_test_cases();
    let mut must_total = 0usize;
    let mut must_passed = 0usize;
    let mut should_total = 0usize;
    let mut should_passed = 0usize;
    let mut failed = 0usize;
    let mut unrun = 0usize;

    println!("| Test Case | Requirement Level | Status | Detail |");
    println!("|-----------|-------------------|--------|--------|");
    for case in &test_cases {
        match case.requirement_level {
            RequirementLevel::Must => must_total += 1,
            RequirementLevel::Should => should_total += 1,
        }
        let result = run_span_status_conformance_test(case, verbose);
        let (status, detail) = match &result {
            ConformanceTestResult::Pass => {
                match case.requirement_level {
                    RequirementLevel::Must => must_passed += 1,
                    RequirementLevel::Should => should_passed += 1,
                }
                (
                    "PASS",
                    "ended/exported spans matched pinned opentelemetry_sdk".to_owned(),
                )
            }
            ConformanceTestResult::Fail { reason } => {
                failed += 1;
                ("FAIL", reason.replace('|', "\\|"))
            }
            ConformanceTestResult::Unrun { reason } => {
                unrun += 1;
                ("UNRUN", reason.replace('|', "\\|"))
            }
        };
        println!(
            "| {} | {} | {} | {} |",
            case.name,
            case.requirement_level.as_str(),
            status,
            detail
        );
    }

    println!();
    println!("MUST: {must_passed}/{must_total}");
    println!("SHOULD: {should_passed}/{should_total}");
    println!("Failed: {failed}");
    println!("Unrun: {unrun}");
    println!("{}", final_status_line(test_cases.len(), failed, unrun));

    let exit_code = exit_code_for_summary(test_cases.len(), failed, unrun);
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

const fn exit_code_for_result(result: &ConformanceTestResult) -> i32 {
    match result {
        ConformanceTestResult::Pass => 0,
        ConformanceTestResult::Fail { .. } => 1,
        ConformanceTestResult::Unrun { .. } => 2,
    }
}

const fn exit_code_for_summary(total: usize, failed: usize, unrun: usize) -> i32 {
    if total == 0 || unrun > 0 {
        2
    } else if failed > 0 {
        1
    } else {
        0
    }
}

fn final_status_line(total: usize, failed: usize, unrun: usize) -> String {
    if total == 0 {
        "NO TESTS EXECUTED".to_owned()
    } else if failed > 0 {
        format!("FAILURES PRESENT ({failed} failed, {unrun} unrun)")
    } else if unrun > 0 {
        format!("INCOMPLETE COVERAGE ({unrun} unrun)")
    } else {
        "ALL TESTS PASSED - live span status reference matched".to_owned()
    }
}

fn run_span_status_conformance_test(
    test_case: &SpanStatusTestCase,
    verbose: bool,
) -> ConformanceTestResult {
    if test_case.span_inputs.is_empty() {
        return ConformanceTestResult::Unrun {
            reason: format!(
                "test case '{}' has no span inputs to execute",
                test_case.name
            ),
        };
    }

    let asupersync_req = match export_and_decode_asupersync_spans(test_case) {
        Ok(req) => req,
        Err(err) => {
            return ConformanceTestResult::Fail {
                reason: format!("asupersync live span export failed: {err}"),
            };
        }
    };

    let sdk_req = match export_and_decode_sdk_spans(test_case) {
        Ok(req) => req,
        Err(err) => {
            return ConformanceTestResult::Fail {
                reason: format!("opentelemetry_sdk live span export failed: {err}"),
            };
        }
    };

    if verbose {
        println!(
            "\n    asupersync spans={}, sdk spans={}",
            extract_exported_statuses(&asupersync_req).len(),
            extract_exported_statuses(&sdk_req).len()
        );
    }

    match compare_decoded_trace_statuses(&asupersync_req, &sdk_req, test_case.span_inputs.len()) {
        Ok(()) => ConformanceTestResult::Pass,
        Err(reason) => ConformanceTestResult::Fail { reason },
    }
}

/// Drive ordered status updates on live `asupersync::TestSpan` instances, end
/// each span, export to OTLP/Trace protobuf, and decode the wire payload.
fn export_and_decode_asupersync_spans(
    test_case: &SpanStatusTestCase,
) -> Result<ExportTraceServiceRequest, String> {
    let mut spans = Vec::with_capacity(test_case.span_inputs.len());
    for input in &test_case.span_inputs {
        let trace_id = TraceId::from_bytes(input.trace_id);
        let span_id = SpanId::from_bytes(input.span_id);
        let span_context = SpanContext::new(
            trace_id,
            span_id,
            TraceFlags::SAMPLED,
            false,
            TraceState::default(),
        );
        let parent_context = input.parent_span_id.map(|parent_id| {
            SpanContext::new(
                trace_id,
                SpanId::from_bytes(parent_id),
                TraceFlags::SAMPLED,
                false,
                TraceState::default(),
            )
        });

        let mut span = TestSpan::new(&input.name, input.span_kind.clone());
        span.context = span_context;
        span.start_time = input.start_time;
        span.parent_context = parent_context;

        for (key, value) in &input.attributes {
            span.set_attribute(key, value);
        }
        for event in &input.events {
            let attributes: HashMap<String, String> = event.attributes.iter().cloned().collect();
            span.add_event(&event.name, attributes);
        }

        // Drive live status updates in exact order before ending.
        for status in &input.status_updates {
            span.set_status(status.clone());
        }

        // End the span with its deterministic end timestamp before exporting.
        span.end();
        span.end_time = Some(input.end_time);

        // Apply post-end updates to verify immutability after end().
        for status in &input.post_end_status_updates {
            span.set_status(status.clone());
        }

        spans.push(span);
    }

    let request = traces_request("test-service", 0, OTEL_SCOPE_NAME, &spans);
    let wire = request.encode_to_vec();
    ExportTraceServiceRequest::decode(wire.as_slice())
        .map_err(|err| format!("prost decode of asupersync OTLP/Trace failed: {err}"))
}

/// Drive the exact same ordered status updates on live `opentelemetry_sdk` spans,
/// end and export each span via `SdkTracerProvider` + `InMemorySpanExporter`,
/// transform to OTLP/Trace protobuf, and decode the wire payload.
fn export_and_decode_sdk_spans(
    test_case: &SpanStatusTestCase,
) -> Result<ExportTraceServiceRequest, String> {
    let sdk_resource = SdkResource::builder_empty()
        .with_attributes([opentelemetry::KeyValue::new("service.name", "test-service")])
        .build();
    let exporter = InMemorySpanExporterBuilder::new().build();
    let provider = SdkTracerProvider::builder()
        .with_resource(sdk_resource.clone())
        .with_simple_exporter(exporter.clone())
        .build();
    let tracer = provider.tracer(OTEL_SCOPE_NAME);

    for input in &test_case.span_inputs {
        let mut span = tracer
            .span_builder(input.name.clone())
            .with_kind(input.span_kind.clone())
            .with_start_time(input.start_time)
            .start(&tracer);

        for (key, value) in &input.attributes {
            span.set_attribute(opentelemetry::KeyValue::new(key.clone(), value.clone()));
        }

        // Drive live status updates in exact order before ending.
        for status in &input.status_updates {
            span.set_status(status.clone());
        }

        // End and export the span before applying post-end mutation probes.
        span.end_with_timestamp(input.end_time);

        for status in &input.post_end_status_updates {
            span.set_status(status.clone());
        }
    }

    provider
        .force_flush()
        .map_err(|err| format!("SdkTracerProvider::force_flush failed: {err}"))?;
    let finished = exporter
        .get_finished_spans()
        .map_err(|err| format!("InMemorySpanExporter::get_finished_spans failed: {err}"))?;

    let resource_with_schema = ResourceAttributesWithSchema::from(&sdk_resource);
    let resource_spans = group_spans_by_resource_and_scope(finished, &resource_with_schema);
    let request = ExportTraceServiceRequest { resource_spans };

    let wire = request.encode_to_vec();
    ExportTraceServiceRequest::decode(wire.as_slice())
        .map_err(|err| format!("prost decode of opentelemetry_sdk OTLP/Trace failed: {err}"))
}

fn extract_exported_statuses(request: &ExportTraceServiceRequest) -> Vec<ExportedSpanStatus> {
    let spans: Vec<&ProtoSpan> = request
        .resource_spans
        .iter()
        .flat_map(|rs| rs.scope_spans.iter())
        .flat_map(|ss| ss.spans.iter())
        .collect();
    let mut out: Vec<ExportedSpanStatus> = spans
        .into_iter()
        .map(|span| {
            let (code, message) = span.status.as_ref().map_or_else(
                || (ProtoStatusCode::Unset as i32, String::new()),
                |status| (status.code, status.message.clone()),
            );
            ExportedSpanStatus {
                name: span.name.clone(),
                code,
                message,
            }
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn compare_decoded_trace_statuses(
    asupersync_req: &ExportTraceServiceRequest,
    sdk_req: &ExportTraceServiceRequest,
    expected_count: usize,
) -> Result<(), String> {
    let ours = extract_exported_statuses(asupersync_req);
    let theirs = extract_exported_statuses(sdk_req);

    if ours.len() != expected_count || theirs.len() != expected_count {
        return Err(format!(
            "exported span count mismatch: expected={expected_count}, asupersync={}, opentelemetry_sdk={}",
            ours.len(),
            theirs.len()
        ));
    }

    for (idx, (lhs, rhs)) in ours.iter().zip(theirs.iter()).enumerate() {
        if lhs.name != rhs.name {
            return Err(format!(
                "span[{idx}].name mismatch: asupersync={:?} vs opentelemetry_sdk={:?}",
                lhs.name, rhs.name
            ));
        }
        if lhs.code != rhs.code {
            return Err(format!(
                "span[{idx}] ('{}').status.code mismatch: asupersync={} vs opentelemetry_sdk={}",
                lhs.name, lhs.code, rhs.code
            ));
        }
        if lhs.message != rhs.message {
            return Err(format!(
                "span[{idx}] ('{}').status.message mismatch: asupersync={:?} vs opentelemetry_sdk={:?}",
                lhs.name, lhs.message, rhs.message
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_six_span_status_suites_match_pinned_opentelemetry_sdk() {
        let cases = all_test_cases();
        assert_eq!(
            cases.len(),
            6,
            "expected all 6 span status conformance cases"
        );
        for case in &cases {
            let result = run_span_status_conformance_test(case, false);
            assert_eq!(
                result,
                ConformanceTestResult::Pass,
                "span status case '{}' failed against pinned opentelemetry_sdk: {result:?}",
                case.name
            );
        }
    }

    #[test]
    fn negative_controls_localize_mutated_status_code_and_description() {
        let cases = all_test_cases();
        let transitions = cases
            .iter()
            .find(|case| case.name == "status-transitions")
            .expect("status-transitions case");
        let ours = export_and_decode_asupersync_spans(transitions).expect("asupersync spans");
        let sdk = export_and_decode_sdk_spans(transitions).expect("sdk spans");
        compare_decoded_trace_statuses(&ours, &sdk, transitions.span_inputs.len())
            .expect("baseline status parity");

        // Mutate one status code.
        let mut bad_code = ours.clone();
        bad_code.resource_spans[0].scope_spans[0].spans[0]
            .status
            .as_mut()
            .expect("status")
            .code = ProtoStatusCode::Error as i32;
        let err = compare_decoded_trace_statuses(&bad_code, &sdk, transitions.span_inputs.len())
            .expect_err("mutated status code must fail");
        assert!(
            err.contains("status.code mismatch"),
            "expected localized status.code mismatch, got: {err}"
        );

        // Mutate one status description.
        let mut bad_msg = ours;
        bad_msg.resource_spans[0].scope_spans[0].spans[3]
            .status
            .as_mut()
            .expect("status")
            .message = "tampered description".to_owned();
        let err = compare_decoded_trace_statuses(&bad_msg, &sdk, transitions.span_inputs.len())
            .expect_err("mutated status message must fail");
        assert!(
            err.contains("status.message mismatch"),
            "expected localized status.message mismatch, got: {err}"
        );
    }

    #[test]
    fn documents_pinned_sdk_partial_ord_quirk_on_descending_repeated_error_description() {
        // OTel Trace API specifies last Error description wins (`"z-first"` -> `"a-second"` => `"a-second"`).
        // Pinned `opentelemetry_sdk 0.32.1` checks `if status > data.status` with derived PartialOrd on
        // `Status`, which compares Error descriptions lexicographically (`"a-second" < "z-first"`), so the
        // pinned SDK retains `"z-first"` while asupersync records `"a-second"`.
        let descending = SpanStatusTestCase {
            name: "descending-error-quirk",
            description: "descending lexicographic error descriptions",
            requirement_level: RequirementLevel::Should,
            span_inputs: vec![span_with_updates(
                "descending_error",
                vec![Status::error("z-first"), Status::error("a-second")],
                vec![],
                99,
            )],
        };
        let ours = extract_exported_statuses(
            &export_and_decode_asupersync_spans(&descending).expect("asupersync"),
        );
        let sdk =
            extract_exported_statuses(&export_and_decode_sdk_spans(&descending).expect("sdk"));
        assert_eq!(ours[0].code, ProtoStatusCode::Error as i32);
        assert_eq!(sdk[0].code, ProtoStatusCode::Error as i32);
        assert_eq!(ours[0].message, "a-second");
        assert_eq!(sdk[0].message, "z-first");
    }

    #[test]
    fn exit_codes_and_status_lines_separate_failures_and_unrun() {
        assert_eq!(exit_code_for_summary(6, 0, 0), 0);
        assert_eq!(exit_code_for_summary(6, 1, 0), 1);
        assert_eq!(exit_code_for_summary(6, 0, 1), 2);
        assert_eq!(exit_code_for_summary(0, 0, 0), 2);

        assert!(final_status_line(6, 0, 0).contains("live span status reference matched"));
        assert!(final_status_line(6, 1, 2).contains("1 failed, 2 unrun"));
        assert!(final_status_line(6, 0, 2).contains("2 unrun"));
    }

    #[test]
    fn source_contains_no_synthetic_sdk_claims() {
        let source = include_str!("otel_span_status_conformance.rs");
        assert!(!source.contains(concat!("generate_reference_", "otlp_traces_request")));
        assert!(!source.contains(concat!("100% ", "conformant")));
        assert!(!source.contains(concat!("Overall score: ", "100%")));
    }
}
