//! OpenTelemetry LogRecord Exporter Conformance Runner
//!
//! Captures decoded OTLP/Logs protobuf exports from both `asupersync`'s
//! `OwnedOtlpLogs` encoder and the pinned `opentelemetry_sdk`
//! (`SdkLoggerProvider` with `InMemoryLogExporter`, transformed through
//! `opentelemetry_proto`) across all seven log conformance cases (scope,
//! resource attributes, severity, typed values, timestamps, multiple scopes,
//! and wire protobuf round-tripping).

use asupersync::observability::LogLevel;
use asupersync::observability::otel::{
    OtlpLogBody, OtlpLogKeyValueInput, OtlpLogRecordInput, OwnedOtlpLogConfig, OwnedOtlpLogs,
};
use clap::{Arg, Command};
use opentelemetry::logs::{
    AnyValue as SdkLogAnyValue, LogRecord as _, Logger as _, LoggerProvider as _, Severity,
};
use opentelemetry::{
    InstrumentationScope as SdkInstrumentationScope, Key as SdkKey, KeyValue as SdkKeyValue,
    Value as SdkResourceValue,
};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::common::v1::AnyValue as ProtoAnyValue;
use opentelemetry_proto::tonic::common::v1::any_value::Value as ProtoAnyValueKind;
use opentelemetry_proto::transform::common::tonic::ResourceAttributesWithSchema;
use opentelemetry_proto::transform::logs::tonic::group_logs_by_resource_and_scope;
use opentelemetry_sdk::Resource as SdkResource;
use opentelemetry_sdk::logs::{InMemoryLogExporter, LogBatch, SdkLoggerProvider};
use prost::Message;
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const REPLAY_COMMAND: &str = "cargo run --locked --manifest-path conformance/Cargo.toml --bin otel_logs_exporter_conformance -- all";
const COMPILED_FEATURES: &str = "asupersync[metrics,test-internals,tracing-integration,fuzz],opentelemetry_sdk[rt-tokio,trace,metrics,testing],opentelemetry-proto[full]";

/// Conformance test result tracking.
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

/// Typed value model shared across both implementations for body, record
/// attributes, and resource attributes.
#[derive(Debug, Clone, PartialEq)]
enum TypedValue {
    String(String),
    Int(i64),
    Double(f64),
    Bool(bool),
    Bytes(Vec<u8>),
    Array(Vec<TypedValue>),
    KvList(Vec<(String, TypedValue)>),
}

/// Input for a single log record driven through both implementations.
#[derive(Debug, Clone)]
struct TestLogInput {
    timestamp: SystemTime,
    observed_timestamp: SystemTime,
    severity: Severity,
    body: TypedValue,
    attributes: Vec<(String, TypedValue)>,
    resource_attributes: Vec<(String, TypedValue)>,
    scope_name: String,
    scope_version: Option<String>,
}

/// Test case for LogRecord exporter conformance.
struct LogExporterTestCase {
    name: &'static str,
    description: &'static str,
    log_inputs: Vec<TestLogInput>,
    requirement_level: RequirementLevel,
}

/// Normalized comparable value extracted from decoded OTLP protobuf `AnyValue`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum NormalizedValue {
    String(String),
    Bool(bool),
    Int(i64),
    DoubleBits(u64),
    Bytes(Vec<u8>),
    Array(Vec<NormalizedValue>),
    KvList(BTreeMap<String, NormalizedValue>),
}

/// Canonical normalized representation of one decoded OTLP exported log record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct NormalizedExportedLog {
    resource_attributes: BTreeMap<String, NormalizedValue>,
    scope_name: String,
    scope_version: String,
    time_unix_nano: u64,
    observed_time_unix_nano: u64,
    severity_number: i32,
    severity_text: String,
    body: Option<NormalizedValue>,
    attributes: BTreeMap<String, NormalizedValue>,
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

    let matches = Command::new("otel_logs_exporter_conformance")
        .version("0.2.0")
        .about("OpenTelemetry LogRecord exporter differential conformance runner against pinned opentelemetry_sdk")
        .arg(
            Arg::new("test")
                .help("Test to run")
                .value_parser([
                    "basic-log-export",
                    "severity-levels",
                    "attributes",
                    "timestamps",
                    "multiple-scopes",
                    "resource-attributes",
                    "protobuf-serialization",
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
        "report" => {
            generate_compliance_report(verbose);
        }
        "all" => {
            run_all_tests(verbose);
        }
        single => {
            let Some(case) = all_test_cases()
                .into_iter()
                .find(|case| case.name == single)
            else {
                eprintln!("Unknown test: {single}");
                std::process::exit(1);
            };
            print_provenance_header();
            let result = run_log_export_conformance_test(&case, verbose);
            let exit_code = exit_code_for_result(&result);
            match &result {
                ConformanceTestResult::Pass => {
                    println!(
                        "PASS: {} (live LogRecord exporter reference matched)",
                        case.name
                    );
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

fn all_test_cases() -> Vec<LogExporterTestCase> {
    let base_ts = UNIX_EPOCH + Duration::from_secs(1_640_995_200);
    let base_obs = UNIX_EPOCH + Duration::from_secs(1_640_995_201);

    vec![
        LogExporterTestCase {
            name: "basic-log-export",
            description: "Basic log record export with scope version, resource, severity, timestamps, body, and attributes",
            requirement_level: RequirementLevel::Must,
            log_inputs: vec![TestLogInput {
                timestamp: base_ts,
                observed_timestamp: base_obs,
                severity: Severity::Info,
                body: TypedValue::String("Test log message".to_owned()),
                attributes: vec![("key1".to_owned(), TypedValue::String("value1".to_owned()))],
                resource_attributes: vec![(
                    "service.name".to_owned(),
                    TypedValue::String("test-service".to_owned()),
                )],
                scope_name: "test-scope".to_owned(),
                scope_version: Some("1.0.0".to_owned()),
            }],
        },
        LogExporterTestCase {
            name: "severity-levels",
            description: "All six severity bands (Trace, Debug, Info, Warn, Error, Fatal) match OTLP numbers and text",
            requirement_level: RequirementLevel::Must,
            log_inputs: vec![
                create_test_log(Severity::Trace, "Trace message", 0),
                create_test_log(Severity::Debug, "Debug message", 1),
                create_test_log(Severity::Info, "Info message", 2),
                create_test_log(Severity::Warn, "Warn message", 3),
                create_test_log(Severity::Error, "Error message", 4),
                create_test_log(Severity::Fatal, "Fatal message", 5),
            ],
        },
        LogExporterTestCase {
            name: "attributes",
            description: "Typed log attributes and structured body values preserve exact OTLP AnyValue types",
            requirement_level: RequirementLevel::Must,
            log_inputs: vec![TestLogInput {
                timestamp: base_ts,
                observed_timestamp: base_obs,
                severity: Severity::Info,
                body: TypedValue::KvList(vec![
                    ("body_bool".to_owned(), TypedValue::Bool(true)),
                    ("body_int".to_owned(), TypedValue::Int(-7)),
                    (
                        "body_text".to_owned(),
                        TypedValue::String("structured-body".to_owned()),
                    ),
                ]),
                attributes: vec![
                    (
                        "string_attr".to_owned(),
                        TypedValue::String("string_value".to_owned()),
                    ),
                    ("int_attr".to_owned(), TypedValue::Int(42)),
                    ("bool_attr".to_owned(), TypedValue::Bool(true)),
                    ("float_attr".to_owned(), TypedValue::Double(3.125)),
                    (
                        "bytes_attr".to_owned(),
                        TypedValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]),
                    ),
                    (
                        "array_attr".to_owned(),
                        TypedValue::Array(vec![
                            TypedValue::Int(1),
                            TypedValue::String("two".to_owned()),
                            TypedValue::Bool(false),
                        ]),
                    ),
                ],
                resource_attributes: vec![(
                    "service.name".to_owned(),
                    TypedValue::String("attr-test".to_owned()),
                )],
                scope_name: "attributes-scope".to_owned(),
                scope_version: Some("0.7.0".to_owned()),
            }],
        },
        LogExporterTestCase {
            name: "timestamps",
            description: "Nanosecond event timestamps, observed timestamps, and epoch zero timestamps match exactly",
            requirement_level: RequirementLevel::Must,
            log_inputs: vec![
                TestLogInput {
                    timestamp: UNIX_EPOCH + Duration::from_nanos(1_640_995_200_123_456_789),
                    observed_timestamp: UNIX_EPOCH
                        + Duration::from_nanos(1_640_995_200_987_654_321),
                    severity: Severity::Info,
                    body: TypedValue::String("Timestamp precision test".to_owned()),
                    attributes: vec![],
                    resource_attributes: vec![(
                        "service.name".to_owned(),
                        TypedValue::String("timestamp-test".to_owned()),
                    )],
                    scope_name: "timestamp-scope".to_owned(),
                    scope_version: None,
                },
                TestLogInput {
                    timestamp: UNIX_EPOCH,
                    observed_timestamp: UNIX_EPOCH,
                    severity: Severity::Debug,
                    body: TypedValue::String("Epoch zero timestamp test".to_owned()),
                    attributes: vec![],
                    resource_attributes: vec![(
                        "service.name".to_owned(),
                        TypedValue::String("timestamp-test".to_owned()),
                    )],
                    scope_name: "timestamp-scope".to_owned(),
                    scope_version: None,
                },
            ],
        },
        LogExporterTestCase {
            name: "multiple-scopes",
            description: "Multiple instrumentation scopes (with and without versions) group and export identically",
            requirement_level: RequirementLevel::Should,
            log_inputs: vec![
                create_test_log_with_scope(
                    Severity::Info,
                    "Message from scope 1",
                    "scope1",
                    Some("1.0.0"),
                    0,
                ),
                create_test_log_with_scope(
                    Severity::Warn,
                    "Message from scope 2",
                    "scope2",
                    Some("2.0.0"),
                    1,
                ),
                create_test_log_with_scope(
                    Severity::Error,
                    "Message from scope 3",
                    "scope3",
                    None,
                    2,
                ),
            ],
        },
        LogExporterTestCase {
            name: "resource-attributes",
            description: "Typed string, integer, double, and boolean resource attributes export identically",
            requirement_level: RequirementLevel::Must,
            log_inputs: vec![TestLogInput {
                timestamp: base_ts,
                observed_timestamp: base_obs,
                severity: Severity::Info,
                body: TypedValue::String("Resource attributes test".to_owned()),
                attributes: vec![(
                    "component".to_owned(),
                    TypedValue::String("exporter".to_owned()),
                )],
                resource_attributes: vec![
                    (
                        "service.name".to_owned(),
                        TypedValue::String("resource-test".to_owned()),
                    ),
                    (
                        "service.version".to_owned(),
                        TypedValue::String("1.0.0".to_owned()),
                    ),
                    (
                        "deployment.environment".to_owned(),
                        TypedValue::String("staging".to_owned()),
                    ),
                    ("host.cpu_count".to_owned(), TypedValue::Int(8)),
                    ("service.canary".to_owned(), TypedValue::Bool(true)),
                ],
                scope_name: "resource-scope".to_owned(),
                scope_version: Some("1.2.3".to_owned()),
            }],
        },
        LogExporterTestCase {
            name: "protobuf-serialization",
            description: "Wire protobuf encode/decode round-trips match across resource, scope, severity, typed attributes, and timestamps",
            requirement_level: RequirementLevel::Must,
            log_inputs: vec![TestLogInput {
                timestamp: UNIX_EPOCH + Duration::from_nanos(1_700_000_000_000_000_042),
                observed_timestamp: UNIX_EPOCH + Duration::from_nanos(1_700_000_000_000_000_099),
                severity: Severity::Warn,
                body: TypedValue::String("Protobuf round-trip message".to_owned()),
                attributes: vec![
                    ("attempt".to_owned(), TypedValue::Int(3)),
                    ("retriable".to_owned(), TypedValue::Bool(false)),
                    ("latency_ms".to_owned(), TypedValue::Double(12.5)),
                ],
                resource_attributes: vec![
                    (
                        "service.name".to_owned(),
                        TypedValue::String("proto-test".to_owned()),
                    ),
                    (
                        "service.instance.id".to_owned(),
                        TypedValue::String("node-7".to_owned()),
                    ),
                ],
                scope_name: "proto-scope".to_owned(),
                scope_version: Some("3.0.0".to_owned()),
            }],
        },
    ]
}

fn run_all_tests(verbose: bool) {
    println!("=== OpenTelemetry LogRecord Exporter Conformance Testing ===\n");
    print_provenance_header();

    let test_cases = all_test_cases();
    let total = test_cases.len();
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut unrun = 0usize;

    println!(
        "Running {total} LogRecord exporter differential tests against pinned opentelemetry_sdk\n"
    );

    for test_case in &test_cases {
        print!(
            "  Testing {}: {} ... ",
            test_case.name, test_case.description
        );
        let result = run_log_export_conformance_test(test_case, verbose);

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
    println!("\n{}", final_status_line(total, failed, unrun));

    let exit_code = exit_code_for_summary(total, failed, unrun);
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

fn generate_compliance_report(verbose: bool) {
    println!("=== OpenTelemetry LogRecord Exporter Compliance Report ===\n");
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
        let result = run_log_export_conformance_test(case, verbose);
        let (status, detail) = match &result {
            ConformanceTestResult::Pass => {
                match case.requirement_level {
                    RequirementLevel::Must => must_passed += 1,
                    RequirementLevel::Should => should_passed += 1,
                }
                (
                    "PASS",
                    "decoded OTLP/Logs matched pinned opentelemetry_sdk".to_owned(),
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
        "ALL TESTS PASSED - live LogRecord exporter reference matched".to_owned()
    }
}

/// Execute one test case against BOTH `asupersync::observability::otel::OwnedOtlpLogs`
/// and pinned `opentelemetry_sdk` (`SdkLoggerProvider` + `InMemoryLogExporter`),
/// decode both OTLP protobuf wire payloads, and compare every exported field.
fn run_log_export_conformance_test(
    test_case: &LogExporterTestCase,
    verbose: bool,
) -> ConformanceTestResult {
    if test_case.log_inputs.is_empty() {
        return ConformanceTestResult::Unrun {
            reason: format!(
                "test case '{}' has no log inputs to execute",
                test_case.name
            ),
        };
    }

    let asupersync_decoded = match export_and_decode_asupersync_logs(test_case) {
        Ok(req) => req,
        Err(err) => {
            return ConformanceTestResult::Fail {
                reason: format!("asupersync OTLP/Logs export failed: {err}"),
            };
        }
    };

    let sdk_decoded = match export_and_decode_sdk_logs(test_case) {
        Ok(req) => req,
        Err(err) => {
            return ConformanceTestResult::Fail {
                reason: format!("opentelemetry_sdk OTLP/Logs export failed: {err}"),
            };
        }
    };

    if verbose {
        println!(
            "\n    asupersync resource_logs={}, sdk resource_logs={}",
            asupersync_decoded.resource_logs.len(),
            sdk_decoded.resource_logs.len()
        );
    }

    match compare_decoded_logs_requests(&asupersync_decoded, &sdk_decoded) {
        Ok(matched_count) => {
            if matched_count != test_case.log_inputs.len() {
                ConformanceTestResult::Fail {
                    reason: format!(
                        "exported record count mismatch vs input: input={}, exported={matched_count}",
                        test_case.log_inputs.len()
                    ),
                }
            } else {
                ConformanceTestResult::Pass
            }
        }
        Err(reason) => ConformanceTestResult::Fail { reason },
    }
}

fn export_and_decode_asupersync_logs(
    test_case: &LogExporterTestCase,
) -> Result<ExportLogsServiceRequest, String> {
    let mut grouped: BTreeMap<(String, String), Vec<&TestLogInput>> = BTreeMap::new();
    for input in &test_case.log_inputs {
        let key = (
            input.scope_name.clone(),
            input.scope_version.clone().unwrap_or_default(),
        );
        grouped.entry(key).or_default().push(input);
    }

    let mut merged = ExportLogsServiceRequest::default();
    for ((scope_name, scope_version), inputs) in grouped {
        let decoded_group = export_asupersync_scope_group(scope_name, scope_version, &inputs)?;
        for req in decoded_group {
            merged.resource_logs.extend(req.resource_logs);
        }
    }

    // Round-trip through prost wire encoding/decoding to verify full protobuf fidelity.
    let wire = merged.encode_to_vec();
    ExportLogsServiceRequest::decode(wire.as_slice())
        .map_err(|err| format!("round-trip prost decode failed: {err}"))
}

fn build_scalar_body(value: &TypedValue) -> Result<OtlpLogBody<'_>, String> {
    match value {
        TypedValue::String(v) => Ok(OtlpLogBody::String(v.as_str())),
        TypedValue::Int(v) => Ok(OtlpLogBody::Int(*v)),
        TypedValue::Double(v) => Ok(OtlpLogBody::Double(*v)),
        TypedValue::Bool(v) => Ok(OtlpLogBody::Bool(*v)),
        TypedValue::Bytes(v) => Ok(OtlpLogBody::Bytes(v.as_slice())),
        TypedValue::Array(_) | TypedValue::KvList(_) => {
            Err("expected scalar leaf inside nested container".to_owned())
        }
    }
}

fn build_asupersync_kv_slice(
    attrs: &[(String, TypedValue)],
) -> Result<Vec<OtlpLogKeyValueInput<'_>>, String> {
    attrs
        .iter()
        .map(|(k, v)| Ok(OtlpLogKeyValueInput::new(k.as_str(), build_scalar_body(v)?)))
        .collect()
}

// Keep staged attribute array/kv buffers alive for the duration of one `OwnedOtlpLogs::collect` call.
fn export_asupersync_scope_group(
    scope_name: String,
    scope_version: String,
    inputs: &[&TestLogInput],
) -> Result<Vec<ExportLogsServiceRequest>, String> {
    let resource_attrs_src = inputs
        .first()
        .map(|first| first.resource_attributes.as_slice())
        .unwrap_or(&[]);

    let mapper =
        OwnedOtlpLogs::try_new(OwnedOtlpLogConfig::new().with_scope(scope_name, scope_version))
            .map_err(|err| format!("OwnedOtlpLogs::try_new: {err}"))?;

    let resource_attrs = build_asupersync_kv_slice(resource_attrs_src)?;

    // Build per-record nested array/kvlist buffers whose lifetimes outlive `record_inputs`.
    let mut body_arrays: Vec<Vec<OtlpLogBody<'_>>> = Vec::new();
    let mut body_kv_lists: Vec<Vec<OtlpLogKeyValueInput<'_>>> = Vec::new();
    let mut attr_arrays: Vec<Vec<OtlpLogBody<'_>>> = Vec::new();
    let mut attr_kv_lists: Vec<Vec<OtlpLogKeyValueInput<'_>>> = Vec::new();

    // First pass: materialize nested containers so Vec reallocations never invalidate references.
    enum BodySlot {
        Scalar,
        Array(usize),
        KvList(usize),
    }
    enum AttrSlot {
        Scalar,
        Array(usize),
        KvList(usize),
    }

    let mut body_slots = Vec::with_capacity(inputs.len());
    let mut attr_slots: Vec<Vec<AttrSlot>> = Vec::with_capacity(inputs.len());

    for input in inputs {
        match &input.body {
            TypedValue::Array(items) => {
                let mut vec = Vec::with_capacity(items.len());
                for item in items {
                    vec.push(build_scalar_body(item)?);
                }
                let idx = body_arrays.len();
                body_arrays.push(vec);
                body_slots.push(BodySlot::Array(idx));
            }
            TypedValue::KvList(entries) => {
                let mut vec = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    vec.push(OtlpLogKeyValueInput::new(k.as_str(), build_scalar_body(v)?));
                }
                let idx = body_kv_lists.len();
                body_kv_lists.push(vec);
                body_slots.push(BodySlot::KvList(idx));
            }
            _ => body_slots.push(BodySlot::Scalar),
        }

        let mut rec_attr_slots = Vec::with_capacity(input.attributes.len());
        for (_, val) in &input.attributes {
            match val {
                TypedValue::Array(items) => {
                    let mut vec = Vec::with_capacity(items.len());
                    for item in items {
                        vec.push(build_scalar_body(item)?);
                    }
                    let idx = attr_arrays.len();
                    attr_arrays.push(vec);
                    rec_attr_slots.push(AttrSlot::Array(idx));
                }
                TypedValue::KvList(entries) => {
                    let mut vec = Vec::with_capacity(entries.len());
                    for (k, v) in entries {
                        vec.push(OtlpLogKeyValueInput::new(k.as_str(), build_scalar_body(v)?));
                    }
                    let idx = attr_kv_lists.len();
                    attr_kv_lists.push(vec);
                    rec_attr_slots.push(AttrSlot::KvList(idx));
                }
                _ => rec_attr_slots.push(AttrSlot::Scalar),
            }
        }
        attr_slots.push(rec_attr_slots);
    }

    // Second pass: all container Vecs are now immutable, so slice borrows are stable.
    let mut record_attr_vecs: Vec<Vec<OtlpLogKeyValueInput<'_>>> = Vec::with_capacity(inputs.len());
    for (input, slots) in inputs.iter().zip(&attr_slots) {
        let mut attrs = Vec::with_capacity(input.attributes.len());
        for ((k, v), slot) in input.attributes.iter().zip(slots) {
            let otlp_val = match slot {
                AttrSlot::Scalar => build_scalar_body(v)?,
                AttrSlot::Array(idx) => OtlpLogBody::Array(attr_arrays[*idx].as_slice()),
                AttrSlot::KvList(idx) => OtlpLogBody::KeyValueList(attr_kv_lists[*idx].as_slice()),
            };
            attrs.push(OtlpLogKeyValueInput::new(k.as_str(), otlp_val));
        }
        record_attr_vecs.push(attrs);
    }

    let mut record_inputs = Vec::with_capacity(inputs.len());
    for ((input, bslot), attrs) in inputs.iter().zip(&body_slots).zip(&record_attr_vecs) {
        let body = match bslot {
            BodySlot::Scalar => build_scalar_body(&input.body)?,
            BodySlot::Array(idx) => OtlpLogBody::Array(body_arrays[*idx].as_slice()),
            BodySlot::KvList(idx) => OtlpLogBody::KeyValueList(body_kv_lists[*idx].as_slice()),
        };
        let (sev_num, sev_text) = severity_number_and_text(input.severity);
        let time_unix_nano = system_time_to_nanos(input.timestamp)?;
        let observed_time_unix_nano = system_time_to_nanos(input.observed_timestamp)?;
        let rec = OtlpLogRecordInput::new(LogLevel::Info, body, time_unix_nano)
            .with_observed_time_unix_nano(observed_time_unix_nano)
            .with_severity(sev_num, sev_text)
            .with_attributes(attrs.as_slice());
        record_inputs.push(rec);
    }

    let collection = mapper
        .collect(&record_inputs, &resource_attrs)
        .map_err(|err| format!("OwnedOtlpLogs::collect: {err}"))?;

    let mut decoded_requests = Vec::with_capacity(collection.requests().len());
    for wire_bytes in collection.requests() {
        let decoded = ExportLogsServiceRequest::decode(wire_bytes.as_slice())
            .map_err(|err| format!("prost decode of asupersync OTLP/Logs failed: {err}"))?;
        decoded_requests.push(decoded);
    }
    Ok(decoded_requests)
}

/// Export through the pinned `opentelemetry_sdk` (`SdkLoggerProvider` +
/// `InMemoryLogExporter`) and decode its OTLP wire protobuf representation.
fn export_and_decode_sdk_logs(
    test_case: &LogExporterTestCase,
) -> Result<ExportLogsServiceRequest, String> {
    let resource_attrs_src = test_case
        .log_inputs
        .first()
        .map(|first| first.resource_attributes.as_slice())
        .unwrap_or(&[]);

    let sdk_resource_kvs: Vec<SdkKeyValue> = resource_attrs_src
        .iter()
        .map(|(k, v)| Ok(SdkKeyValue::new(k.clone(), to_sdk_resource_value(v)?)))
        .collect::<Result<Vec<_>, String>>()?;

    let sdk_resource = SdkResource::builder_empty()
        .with_attributes(sdk_resource_kvs)
        .build();

    let exporter = InMemoryLogExporter::default();
    let provider = SdkLoggerProvider::builder()
        .with_resource(sdk_resource.clone())
        .with_simple_exporter(exporter.clone())
        .build();

    for input in &test_case.log_inputs {
        let mut scope_builder = SdkInstrumentationScope::builder(input.scope_name.clone());
        if let Some(version) = &input.scope_version {
            scope_builder = scope_builder.with_version(version.clone());
        }
        let logger = provider.logger_with_scope(scope_builder.build());

        let mut record = logger.create_log_record();
        record.set_timestamp(input.timestamp);
        record.set_observed_timestamp(input.observed_timestamp);
        record.set_severity_number(input.severity);
        let (_, sev_text) = severity_number_and_text(input.severity);
        record.set_severity_text(sev_text);
        record.set_body(to_sdk_log_any_value(&input.body));
        for (k, v) in &input.attributes {
            record.add_attribute(k.clone(), to_sdk_log_any_value(v));
        }
        logger.emit(record);
    }

    provider
        .force_flush()
        .map_err(|err| format!("SdkLoggerProvider::force_flush failed: {err}"))?;

    let emitted = exporter
        .get_emitted_logs()
        .map_err(|err| format!("InMemoryLogExporter::get_emitted_logs failed: {err}"))?;

    let batch_refs: Vec<_> = emitted
        .iter()
        .map(|entry| (&entry.record, &entry.instrumentation))
        .collect();
    let log_batch = LogBatch::new(&batch_refs);
    let resource_with_schema = ResourceAttributesWithSchema::from(&sdk_resource);
    let resource_logs = group_logs_by_resource_and_scope(&log_batch, &resource_with_schema);
    let request = ExportLogsServiceRequest { resource_logs };

    let wire = request.encode_to_vec();
    ExportLogsServiceRequest::decode(wire.as_slice()).map_err(|err| {
        format!("round-trip prost decode of opentelemetry_sdk OTLP/Logs failed: {err}")
    })
}

fn to_sdk_resource_value(value: &TypedValue) -> Result<SdkResourceValue, String> {
    match value {
        TypedValue::String(v) => Ok(SdkResourceValue::String(v.clone().into())),
        TypedValue::Int(v) => Ok(SdkResourceValue::I64(*v)),
        TypedValue::Double(v) => Ok(SdkResourceValue::F64(*v)),
        TypedValue::Bool(v) => Ok(SdkResourceValue::Bool(*v)),
        TypedValue::Bytes(_) | TypedValue::Array(_) | TypedValue::KvList(_) => {
            Err("unsupported complex value in SDK resource attribute".to_owned())
        }
    }
}

fn to_sdk_log_any_value(value: &TypedValue) -> SdkLogAnyValue {
    match value {
        TypedValue::String(v) => SdkLogAnyValue::String(v.clone().into()),
        TypedValue::Int(v) => SdkLogAnyValue::Int(*v),
        TypedValue::Double(v) => SdkLogAnyValue::Double(*v),
        TypedValue::Bool(v) => SdkLogAnyValue::Boolean(*v),
        TypedValue::Bytes(v) => SdkLogAnyValue::Bytes(Box::new(v.clone())),
        TypedValue::Array(items) => {
            SdkLogAnyValue::ListAny(Box::new(items.iter().map(to_sdk_log_any_value).collect()))
        }
        TypedValue::KvList(entries) => {
            let map: HashMap<SdkKey, SdkLogAnyValue> = entries
                .iter()
                .map(|(k, v)| (SdkKey::new(k.clone()), to_sdk_log_any_value(v)))
                .collect();
            SdkLogAnyValue::Map(Box::new(map))
        }
    }
}

fn system_time_to_nanos(time: SystemTime) -> Result<u64, String> {
    let nanos = time
        .duration_since(UNIX_EPOCH)
        .map_err(|err| format!("timestamp predates UNIX_EPOCH: {err}"))?
        .as_nanos();
    u64::try_from(nanos).map_err(|_| format!("timestamp nanos overflow u64: {nanos}"))
}

fn severity_number_and_text(severity: Severity) -> (i32, &'static str) {
    match severity {
        Severity::Trace => (1, "TRACE"),
        Severity::Trace2 => (2, "TRACE2"),
        Severity::Trace3 => (3, "TRACE3"),
        Severity::Trace4 => (4, "TRACE4"),
        Severity::Debug => (5, "DEBUG"),
        Severity::Debug2 => (6, "DEBUG2"),
        Severity::Debug3 => (7, "DEBUG3"),
        Severity::Debug4 => (8, "DEBUG4"),
        Severity::Info => (9, "INFO"),
        Severity::Info2 => (10, "INFO2"),
        Severity::Info3 => (11, "INFO3"),
        Severity::Info4 => (12, "INFO4"),
        Severity::Warn => (13, "WARN"),
        Severity::Warn2 => (14, "WARN2"),
        Severity::Warn3 => (15, "WARN3"),
        Severity::Warn4 => (16, "WARN4"),
        Severity::Error => (17, "ERROR"),
        Severity::Error2 => (18, "ERROR2"),
        Severity::Error3 => (19, "ERROR3"),
        Severity::Error4 => (20, "ERROR4"),
        Severity::Fatal => (21, "FATAL"),
        Severity::Fatal2 => (22, "FATAL2"),
        Severity::Fatal3 => (23, "FATAL3"),
        Severity::Fatal4 => (24, "FATAL4"),
    }
}

fn normalize_proto_any_value(value: &ProtoAnyValue) -> Result<NormalizedValue, String> {
    match value.value.as_ref() {
        Some(ProtoAnyValueKind::StringValue(v)) => Ok(NormalizedValue::String(v.clone())),
        Some(ProtoAnyValueKind::BoolValue(v)) => Ok(NormalizedValue::Bool(*v)),
        Some(ProtoAnyValueKind::IntValue(v)) => Ok(NormalizedValue::Int(*v)),
        Some(ProtoAnyValueKind::DoubleValue(v)) => Ok(NormalizedValue::DoubleBits(v.to_bits())),
        Some(ProtoAnyValueKind::BytesValue(v)) => Ok(NormalizedValue::Bytes(v.clone())),
        Some(ProtoAnyValueKind::ArrayValue(arr)) => {
            let items = arr
                .values
                .iter()
                .map(normalize_proto_any_value)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(NormalizedValue::Array(items))
        }
        Some(ProtoAnyValueKind::KvlistValue(kv)) => {
            let mut map = BTreeMap::new();
            for entry in &kv.values {
                let val = entry
                    .value
                    .as_ref()
                    .ok_or_else(|| format!("kvlist key '{}' missing value", entry.key))?;
                map.insert(entry.key.clone(), normalize_proto_any_value(val)?);
            }
            Ok(NormalizedValue::KvList(map))
        }
        Some(ProtoAnyValueKind::StringValueStrindex(idx)) => {
            Err(format!("unexpected unresolved string table index {idx}"))
        }
        None => Err("AnyValue missing inner value".to_owned()),
    }
}

fn extract_normalized_logs(
    request: &ExportLogsServiceRequest,
) -> Result<Vec<NormalizedExportedLog>, String> {
    let mut records = Vec::new();
    for resource_logs in &request.resource_logs {
        let mut resource_attributes = BTreeMap::new();
        if let Some(resource) = &resource_logs.resource {
            for kv in &resource.attributes {
                let val = kv
                    .value
                    .as_ref()
                    .ok_or_else(|| format!("resource attribute '{}' missing value", kv.key))?;
                resource_attributes.insert(kv.key.clone(), normalize_proto_any_value(val)?);
            }
        }
        for scope_logs in &resource_logs.scope_logs {
            let (scope_name, scope_version) = scope_logs.scope.as_ref().map_or_else(
                || (String::new(), String::new()),
                |scope| (scope.name.clone(), scope.version.clone()),
            );
            for rec in &scope_logs.log_records {
                let body = match rec.body.as_ref() {
                    Some(b) => Some(normalize_proto_any_value(b)?),
                    None => None,
                };
                let mut attributes = BTreeMap::new();
                for kv in &rec.attributes {
                    let val = kv
                        .value
                        .as_ref()
                        .ok_or_else(|| format!("log attribute '{}' missing value", kv.key))?;
                    attributes.insert(kv.key.clone(), normalize_proto_any_value(val)?);
                }
                records.push(NormalizedExportedLog {
                    resource_attributes: resource_attributes.clone(),
                    scope_name: scope_name.clone(),
                    scope_version: scope_version.clone(),
                    time_unix_nano: rec.time_unix_nano,
                    observed_time_unix_nano: rec.observed_time_unix_nano,
                    severity_number: rec.severity_number,
                    severity_text: rec.severity_text.clone(),
                    body,
                    attributes,
                });
            }
        }
    }
    records.sort();
    Ok(records)
}

/// Compare decoded OTLP/Logs requests field-by-field and return a localized
/// diagnostic pinpointing the exact mismatched record and field on failure.
fn compare_decoded_logs_requests(
    asupersync_req: &ExportLogsServiceRequest,
    sdk_req: &ExportLogsServiceRequest,
) -> Result<usize, String> {
    let ours = extract_normalized_logs(asupersync_req)?;
    let theirs = extract_normalized_logs(sdk_req)?;

    if ours.len() != theirs.len() {
        return Err(format!(
            "record count mismatch: asupersync={} vs opentelemetry_sdk={}",
            ours.len(),
            theirs.len()
        ));
    }

    for (idx, (lhs, rhs)) in ours.iter().zip(theirs.iter()).enumerate() {
        if lhs.resource_attributes != rhs.resource_attributes {
            return Err(format!(
                "record[{idx}].resource_attributes mismatch: asupersync={:?} vs opentelemetry_sdk={:?}",
                lhs.resource_attributes, rhs.resource_attributes
            ));
        }
        if lhs.scope_name != rhs.scope_name {
            return Err(format!(
                "record[{idx}].scope.name mismatch: asupersync={:?} vs opentelemetry_sdk={:?}",
                lhs.scope_name, rhs.scope_name
            ));
        }
        if lhs.scope_version != rhs.scope_version {
            return Err(format!(
                "record[{idx}].scope.version mismatch: asupersync={:?} vs opentelemetry_sdk={:?}",
                lhs.scope_version, rhs.scope_version
            ));
        }
        if lhs.time_unix_nano != rhs.time_unix_nano {
            return Err(format!(
                "record[{idx}].time_unix_nano mismatch: asupersync={} vs opentelemetry_sdk={}",
                lhs.time_unix_nano, rhs.time_unix_nano
            ));
        }
        if lhs.observed_time_unix_nano != rhs.observed_time_unix_nano {
            return Err(format!(
                "record[{idx}].observed_time_unix_nano mismatch: asupersync={} vs opentelemetry_sdk={}",
                lhs.observed_time_unix_nano, rhs.observed_time_unix_nano
            ));
        }
        if lhs.severity_number != rhs.severity_number {
            return Err(format!(
                "record[{idx}].severity_number mismatch: asupersync={} vs opentelemetry_sdk={}",
                lhs.severity_number, rhs.severity_number
            ));
        }
        if lhs.severity_text != rhs.severity_text {
            return Err(format!(
                "record[{idx}].severity_text mismatch: asupersync={:?} vs opentelemetry_sdk={:?}",
                lhs.severity_text, rhs.severity_text
            ));
        }
        if lhs.body != rhs.body {
            return Err(format!(
                "record[{idx}].body mismatch: asupersync={:?} vs opentelemetry_sdk={:?}",
                lhs.body, rhs.body
            ));
        }
        if lhs.attributes != rhs.attributes {
            return Err(format!(
                "record[{idx}].attributes mismatch: asupersync={:?} vs opentelemetry_sdk={:?}",
                lhs.attributes, rhs.attributes
            ));
        }
    }

    Ok(ours.len())
}

fn create_test_log(severity: Severity, body: &str, offset_secs: u64) -> TestLogInput {
    let ts = UNIX_EPOCH + Duration::from_secs(1_640_995_200 + offset_secs);
    TestLogInput {
        timestamp: ts,
        observed_timestamp: ts + Duration::from_millis(5),
        severity,
        body: TypedValue::String(body.to_owned()),
        attributes: vec![],
        resource_attributes: vec![(
            "service.name".to_owned(),
            TypedValue::String("test-service".to_owned()),
        )],
        scope_name: "test-scope".to_owned(),
        scope_version: None,
    }
}

fn create_test_log_with_scope(
    severity: Severity,
    body: &str,
    scope: &str,
    version: Option<&str>,
    offset_secs: u64,
) -> TestLogInput {
    let ts = UNIX_EPOCH + Duration::from_secs(1_640_995_200 + offset_secs);
    TestLogInput {
        timestamp: ts,
        observed_timestamp: ts + Duration::from_millis(10),
        severity,
        body: TypedValue::String(body.to_owned()),
        attributes: vec![],
        resource_attributes: vec![(
            "service.name".to_owned(),
            TypedValue::String("multi-scope-test".to_owned()),
        )],
        scope_name: scope.to_owned(),
        scope_version: version.map(str::to_owned),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_seven_log_cases_match_pinned_opentelemetry_sdk() {
        let cases = all_test_cases();
        assert_eq!(cases.len(), 7, "expected all 7 log conformance cases");
        for case in &cases {
            let result = run_log_export_conformance_test(case, false);
            assert_eq!(
                result,
                ConformanceTestResult::Pass,
                "log case '{}' failed against pinned opentelemetry_sdk: {result:?}",
                case.name
            );
        }
    }

    #[test]
    fn negative_controls_localize_single_mutated_exported_field() {
        let cases = all_test_cases();
        let attr_case = cases
            .iter()
            .find(|case| case.name == "attributes")
            .expect("attributes case");
        let ours = export_and_decode_asupersync_logs(attr_case).expect("asupersync export");
        let sdk = export_and_decode_sdk_logs(attr_case).expect("sdk export");
        assert_eq!(
            compare_decoded_logs_requests(&ours, &sdk).expect("baseline parity"),
            1
        );

        // Mutation 1: mutate severity_number.
        let mut mutated_sev = ours.clone();
        mutated_sev.resource_logs[0].scope_logs[0].log_records[0].severity_number = 17;
        let err = compare_decoded_logs_requests(&mutated_sev, &sdk)
            .expect_err("mutated severity_number must fail");
        assert!(
            err.contains("record[0].severity_number"),
            "expected localized severity_number failure, got: {err}"
        );

        // Mutation 2: mutate typed attribute int_attr from Int(42) to String("42").
        let mut mutated_type = ours.clone();
        for kv in &mut mutated_type.resource_logs[0].scope_logs[0].log_records[0].attributes {
            if kv.key == "int_attr" {
                kv.value = Some(ProtoAnyValue {
                    value: Some(ProtoAnyValueKind::StringValue("42".to_owned())),
                });
            }
        }
        let err = compare_decoded_logs_requests(&mutated_type, &sdk)
            .expect_err("mutated typed attribute must fail");
        assert!(
            err.contains("record[0].attributes"),
            "expected localized attributes failure, got: {err}"
        );

        // Mutation 3: mutate timestamp by 1 nanosecond.
        let mut mutated_ts = ours.clone();
        mutated_ts.resource_logs[0].scope_logs[0].log_records[0].time_unix_nano += 1;
        let err = compare_decoded_logs_requests(&mutated_ts, &sdk)
            .expect_err("mutated timestamp must fail");
        assert!(
            err.contains("record[0].time_unix_nano"),
            "expected localized time_unix_nano failure, got: {err}"
        );

        // Mutation 4: mutate scope version.
        let mut mutated_scope = ours.clone();
        mutated_scope.resource_logs[0].scope_logs[0]
            .scope
            .as_mut()
            .expect("scope")
            .version = "9.9.9".to_owned();
        let err = compare_decoded_logs_requests(&mutated_scope, &sdk)
            .expect_err("mutated scope version must fail");
        assert!(
            err.contains("record[0].scope.version"),
            "expected localized scope.version failure, got: {err}"
        );

        // Mutation 5: mutate resource attribute.
        let mut mutated_res = ours;
        mutated_res.resource_logs[0]
            .resource
            .as_mut()
            .expect("resource")
            .attributes[0]
            .value = Some(ProtoAnyValue {
            value: Some(ProtoAnyValueKind::StringValue("wrong-service".to_owned())),
        });
        let err = compare_decoded_logs_requests(&mutated_res, &sdk)
            .expect_err("mutated resource attribute must fail");
        assert!(
            err.contains("record[0].resource_attributes"),
            "expected localized resource_attributes failure, got: {err}"
        );
    }

    #[test]
    fn exit_codes_and_status_lines_separate_failures_and_unrun() {
        assert_eq!(exit_code_for_summary(7, 0, 0), 0);
        assert_eq!(exit_code_for_summary(7, 1, 0), 1);
        assert_eq!(exit_code_for_summary(7, 0, 1), 2);
        assert_eq!(exit_code_for_summary(0, 0, 0), 2);

        assert!(final_status_line(7, 0, 0).contains("live LogRecord exporter reference matched"));
        assert!(final_status_line(7, 1, 2).contains("1 failed, 2 unrun"));
        assert!(final_status_line(7, 0, 2).contains("2 unrun"));
        assert_eq!(final_status_line(0, 0, 0), "NO TESTS EXECUTED");
    }

    #[test]
    fn source_contains_no_synthetic_reference_claims() {
        let source = include_str!("otel_logs_exporter_conformance.rs");
        assert!(!source.contains(concat!("generate_reference_", "otlp_request")));
        assert!(!source.contains(concat!("synthetic reference ", "PASS")));
        assert!(!source.contains(concat!("Overall score: ", "100%")));
    }
}
