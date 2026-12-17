//! OpenTelemetry Span ID Conformance & Randomness Guard
//!
//! Combines three strictly separated verification layers:
//! 1. **Deterministic SDK reference comparisons (PROVEN)**: exercises zero and
//!    nonzero 8-byte span IDs, big-endian byte order, fixed-width lowercase hex
//!    round trips, W3C `traceparent` propagation round trips, and live
//!    `SdkTracerProvider` export with a reproducible `IdGenerator` against
//!    `asupersync::observability::w3c_trace_context::SpanId` and OTLP protobuf
//!    encoding.
//! 2. **Independent statistical health checks (PRESERVED)**: independently
//!    analyzes randomness quality (uniqueness, zero all-zero IDs, entropy,
//!    byte uniformity, Hamming distance) on both `asupersync` and
//!    `opentelemetry_sdk::trace::RandomIdGenerator`. Independent random bytes
//!    are never scored by equality.
//! 3. **Missing SDK coverage (EXPLICITLY UNPROVEN)**: `RandomIdGenerator` uses a
//!    private OS-seeded thread-local RNG without a public seedable constructor,
//!    so seeded default-RNG parity remains explicitly unproven/unrun.

use asupersync::observability::otel::otlp_request_builder::{OTEL_SCOPE_NAME, traces_request};
use asupersync::observability::otel::span_semantics::TestSpan;
use asupersync::observability::w3c_trace_context::{
    SpanId as AsupersyncSpanId, TraceContextError, TraceFlags as AsupersyncTraceFlags,
    TraceId as AsupersyncTraceId, W3CBaggage, W3CTraceContext,
};
use opentelemetry::Context;
use opentelemetry::propagation::{Extractor, Injector, TextMapPropagator};
use opentelemetry::trace::{
    Span as _, SpanContext, SpanId as OtelSpanId, SpanKind, TraceContextExt as _, TraceFlags,
    TraceId as OtelTraceId, TraceState, Tracer as _, TracerProvider as _,
};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::transform::common::tonic::ResourceAttributesWithSchema;
use opentelemetry_proto::transform::trace::tonic::group_spans_by_resource_and_scope;
use opentelemetry_sdk::Resource as SdkResource;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{
    IdGenerator, InMemorySpanExporterBuilder, RandomIdGenerator, SdkTracerProvider,
};
use prost::Message;
use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

const OTEL_SDK_SPAN_ID_PARITY_UNIMPLEMENTED: &str = "deterministic shared-source opentelemetry-sdk span ID parity oracle is not wired; refusing independent-RNG conformance claims";
const REPLAY_COMMAND: &str = "cargo run --locked --manifest-path conformance/Cargo.toml --bin otel_span_id_randomness_conformance";
const COMPILED_FEATURES: &str = "asupersync[metrics,test-internals,tracing-integration,fuzz],opentelemetry_sdk[rt-tokio,trace,metrics,testing],opentelemetry-proto[full]";

const FIXED_VALID_TRACE_BYTES: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
];

/// Reproducible 8-byte Span ID vectors covering zero (invalid), boundaries,
/// and asymmetric big-endian values.
const DETERMINISTIC_SPAN_ID_VECTORS: &[(&str, [u8; 8], bool)] = &[
    ("all_zero_invalid", [0x00; 8], false),
    (
        "lsb_only",
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
        true,
    ),
    (
        "msb_only",
        [0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        true,
    ),
    ("all_ones", [0xff; 8], true),
    (
        "ascending_be",
        [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
        true,
    ),
    (
        "asymmetric_be",
        [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
        true,
    ),
    (
        "descending_be",
        [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10],
        true,
    ),
];

struct SpanIdRandomnessTestCase {
    name: &'static str,
    sample_size: usize,
    description: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct SpanIdData {
    bytes: [u8; 8],
}

impl SpanIdData {
    fn new(bytes: [u8; 8]) -> Self {
        Self { bytes }
    }

    fn is_valid(&self) -> bool {
        self.bytes != [0; 8]
    }

    fn entropy(&self) -> f64 {
        let mut counts = [0u32; 256];
        for &byte in &self.bytes {
            counts[byte as usize] += 1;
        }

        let total = self.bytes.len() as f64;
        let mut entropy = 0.0;
        for &count in &counts {
            if count > 0 {
                let p = count as f64 / total;
                entropy -= p * p.log2();
            }
        }
        entropy
    }

    fn hamming_distance(&self, other: &SpanIdData) -> u32 {
        self.bytes
            .iter()
            .zip(other.bytes.iter())
            .map(|(a, b)| (a ^ b).count_ones())
            .sum()
    }
}

#[derive(Debug)]
struct SpanIdRandomnessAnalysis {
    sample_size: usize,
    unique_count: usize,
    collision_count: usize,
    entropy_mean: f64,
    entropy_std: f64,
    byte_distribution: Vec<[u32; 256]>,
    invalid_count: usize,
    hamming_distances: Vec<u32>,
}

impl SpanIdRandomnessAnalysis {
    fn analyze(span_ids: &[SpanIdData]) -> Self {
        let sample_size = span_ids.len();
        let unique_set: BTreeSet<_> = span_ids.iter().collect();
        let unique_count = unique_set.len();
        let collision_count = sample_size - unique_count;

        let entropies: Vec<f64> = span_ids.iter().map(SpanIdData::entropy).collect();
        let entropy_mean = entropies.iter().sum::<f64>() / entropies.len() as f64;
        let entropy_variance = entropies
            .iter()
            .map(|e| (e - entropy_mean).powi(2))
            .sum::<f64>()
            / entropies.len() as f64;
        let entropy_std = entropy_variance.sqrt();

        let mut byte_distribution = vec![[0u32; 256]; 8];
        for id in span_ids {
            for (pos, &byte) in id.bytes.iter().enumerate() {
                byte_distribution[pos][byte as usize] += 1;
            }
        }

        let invalid_count = span_ids.iter().filter(|id| !id.is_valid()).count();

        let mut hamming_distances = Vec::new();
        if span_ids.len() >= 2 {
            let pair_count = 1000.min(span_ids.len() / 2);
            for i in 0..pair_count {
                let j = (i * 2 + 1) % span_ids.len();
                if i != j {
                    hamming_distances.push(span_ids[i].hamming_distance(&span_ids[j]));
                }
            }
        }

        Self {
            sample_size,
            unique_count,
            collision_count,
            entropy_mean,
            entropy_std,
            byte_distribution,
            invalid_count,
            hamming_distances,
        }
    }

    fn chi_squared_uniformity(&self) -> Vec<f64> {
        let expected = self.sample_size as f64 / 256.0;
        self.byte_distribution
            .iter()
            .map(|dist| {
                dist.iter()
                    .map(|&observed| {
                        let diff = observed as f64 - expected;
                        (diff * diff) / expected
                    })
                    .sum::<f64>()
            })
            .collect()
    }

    fn mean_hamming_distance(&self) -> f64 {
        if self.hamming_distances.is_empty() {
            0.0
        } else {
            self.hamming_distances.iter().sum::<u32>() as f64 / self.hamming_distances.len() as f64
        }
    }
}

#[derive(Debug)]
struct DeterministicSpanIdGenerator {
    trace_id: OtelTraceId,
    span_ids: Vec<OtelSpanId>,
    cursor: AtomicUsize,
}

impl IdGenerator for DeterministicSpanIdGenerator {
    fn new_trace_id(&self) -> OtelTraceId {
        self.trace_id
    }

    fn new_span_id(&self) -> OtelSpanId {
        let idx = self.cursor.fetch_add(1, Ordering::Relaxed);
        self.span_ids[idx % self.span_ids.len()]
    }
}

#[derive(Default)]
struct MapCarrier(HashMap<String, String>);

impl Injector for MapCarrier {
    fn set(&mut self, key: &str, value: String) {
        self.0.insert(key.to_ascii_lowercase(), value);
    }
}

impl Extractor for MapCarrier {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(&key.to_ascii_lowercase()).map(String::as_str)
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(String::as_str).collect()
    }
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

/// Compare 8-byte Span ID representation, validity, big-endian byte order, and
/// hex encoding against `opentelemetry::trace::SpanId`.
fn verify_deterministic_span_id_vector(
    label: &str,
    bytes: [u8; 8],
    expected_valid: bool,
) -> Result<(), String> {
    let asup = AsupersyncSpanId::from_bytes(bytes);
    let otel = OtelSpanId::from_bytes(bytes);

    if asup.to_bytes() != bytes || otel.to_bytes() != bytes {
        return Err(format!(
            "vector '{label}': byte round-trip mismatch: input={bytes:02x?}, asupersync={:02x?}, otel={:02x?}",
            asup.to_bytes(),
            otel.to_bytes()
        ));
    }

    let be_u64 = u64::from_be_bytes(bytes);
    let asup_from_u64 = AsupersyncSpanId::from_u64(be_u64);
    let otel_from_u64 = OtelSpanId::from(be_u64);
    if asup_from_u64.to_bytes() != otel_from_u64.to_bytes() || asup.to_u64() != be_u64 {
        return Err(format!(
            "vector '{label}': big-endian u64 byte-order mismatch: asupersync={:02x?}, otel={:02x?}",
            asup_from_u64.to_bytes(),
            otel_from_u64.to_bytes()
        ));
    }

    let asup_hex = asup.to_hex();
    let otel_hex = format!("{otel:016x}");
    if asup_hex != otel_hex || asup_hex.len() != 16 || span_id_hex_to_bytes(&asup_hex) != bytes {
        return Err(format!(
            "vector '{label}': hex mismatch: asupersync='{asup_hex}', otel='{otel_hex}'"
        ));
    }

    let otel_ctx = SpanContext::new(
        OtelTraceId::from_bytes(FIXED_VALID_TRACE_BYTES),
        otel,
        TraceFlags::SAMPLED,
        false,
        TraceState::default(),
    );
    if asup.is_valid() != expected_valid || otel_ctx.is_valid() != expected_valid {
        return Err(format!(
            "vector '{label}': validity mismatch: expected={expected_valid}, asupersync={}, otel_ctx={}",
            asup.is_valid(),
            otel_ctx.is_valid()
        ));
    }

    // Hex parse + W3C traceparent round-trip parity.
    let traceparent = format!(
        "00-{}-{asup_hex}-01",
        AsupersyncTraceId::from_bytes(FIXED_VALID_TRACE_BYTES).to_hex()
    );
    let propagator = TraceContextPropagator::new();
    let mut carrier = MapCarrier::default();
    carrier.set("traceparent", traceparent.clone());
    let sdk_extracted_cx = propagator.extract(&carrier);
    let sdk_extracted = sdk_extracted_cx.span().span_context().clone();

    if expected_valid {
        let parsed_asup = AsupersyncSpanId::from_str(&asup_hex)
            .map_err(|err| format!("vector '{label}': asupersync FromStr failed: {err}"))?;
        let parsed_otel = OtelSpanId::from_hex(&otel_hex)
            .map_err(|err| format!("vector '{label}': otel from_hex failed: {err}"))?;
        if parsed_asup.to_bytes() != parsed_otel.to_bytes() {
            return Err(format!(
                "vector '{label}': parsed hex bytes mismatch: asupersync={:02x?}, otel={:02x?}",
                parsed_asup.to_bytes(),
                parsed_otel.to_bytes()
            ));
        }

        let w3c = W3CTraceContext::from_str(&traceparent)
            .map_err(|err| format!("vector '{label}': W3CTraceContext::from_str failed: {err}"))?;
        if !sdk_extracted.is_valid() || sdk_extracted.span_id().to_bytes() != w3c.span_id.to_bytes()
        {
            return Err(format!(
                "vector '{label}': traceparent extract mismatch: asupersync={:02x?}, sdk={:02x?}",
                w3c.span_id.to_bytes(),
                sdk_extracted.span_id().to_bytes()
            ));
        }

        // Re-inject from both implementations and verify identical traceparent header.
        let mut sdk_inject_carrier = MapCarrier::default();
        let sdk_ctx = Context::new().with_remote_span_context(otel_ctx);
        propagator.inject_context(&sdk_ctx, &mut sdk_inject_carrier);
        let sdk_tp = sdk_inject_carrier
            .get("traceparent")
            .ok_or_else(|| format!("vector '{label}': SDK did not inject traceparent"))?;
        let asup_w3c = W3CTraceContext {
            trace_id: AsupersyncTraceId::from_bytes(FIXED_VALID_TRACE_BYTES),
            parent_span_id: asup,
            span_id: asup,
            flags: AsupersyncTraceFlags::SAMPLED,
            tracestate: None,
            baggage: W3CBaggage::new(),
        };
        if asup_w3c.to_traceparent() != sdk_tp {
            return Err(format!(
                "vector '{label}': injected traceparent mismatch: asupersync='{}' vs sdk='{sdk_tp}'",
                asup_w3c.to_traceparent()
            ));
        }
    } else {
        match AsupersyncSpanId::from_str(&asup_hex) {
            Err(TraceContextError::InvalidSpanId) => {}
            other => {
                return Err(format!(
                    "vector '{label}': expected InvalidSpanId for all-zero hex, got {other:?}"
                ));
            }
        }
        if W3CTraceContext::from_str(&traceparent).is_ok() {
            return Err(format!(
                "vector '{label}': W3CTraceContext unexpectedly accepted all-zero span ID"
            ));
        }
        if sdk_extracted.is_valid() {
            return Err(format!(
                "vector '{label}': SDK TraceContextPropagator unexpectedly accepted all-zero span ID"
            ));
        }
    }

    Ok(())
}

/// Drive a reproducible `IdGenerator` through a live `SdkTracerProvider` +
/// `InMemorySpanExporter`, encode/decode OTLP protobuf, and compare exported
/// 8-byte `span_id` wire fields against `asupersync`'s OTLP/Trace output.
fn verify_reproducible_sdk_export_span_ids(vectors: &[[u8; 8]]) -> Result<(), String> {
    let sdk_ids: Vec<OtelSpanId> = vectors
        .iter()
        .copied()
        .map(OtelSpanId::from_bytes)
        .collect();
    let generator = DeterministicSpanIdGenerator {
        trace_id: OtelTraceId::from_bytes(FIXED_VALID_TRACE_BYTES),
        span_ids: sdk_ids,
        cursor: AtomicUsize::new(0),
    };
    let sdk_resource = SdkResource::builder_empty()
        .with_attributes([opentelemetry::KeyValue::new(
            "service.name",
            "span-id-check",
        )])
        .build();
    let exporter = InMemorySpanExporterBuilder::new().build();
    let provider = SdkTracerProvider::builder()
        .with_resource(sdk_resource.clone())
        .with_id_generator(generator)
        .with_simple_exporter(exporter.clone())
        .build();
    let tracer = provider.tracer(OTEL_SCOPE_NAME);

    let mut asup_spans = Vec::with_capacity(vectors.len());
    for (idx, bytes) in vectors.iter().enumerate() {
        let name = format!("span_{idx}");
        let start = UNIX_EPOCH + Duration::from_secs(1_700_000_000 + idx as u64);
        let end = start + Duration::from_secs(1);

        let mut sdk_span = tracer
            .span_builder(name.clone())
            .with_kind(SpanKind::Internal)
            .with_start_time(start)
            .start(&tracer);
        sdk_span.end_with_timestamp(end);

        let mut asup_span = TestSpan::new(&name, SpanKind::Internal);
        asup_span.context = SpanContext::new(
            OtelTraceId::from_bytes(FIXED_VALID_TRACE_BYTES),
            OtelSpanId::from_bytes(AsupersyncSpanId::from_bytes(*bytes).to_bytes()),
            TraceFlags::SAMPLED,
            false,
            TraceState::default(),
        );
        asup_span.start_time = start;
        asup_span.end_time = Some(end);
        asup_spans.push(asup_span);
    }

    provider
        .force_flush()
        .map_err(|err| format!("SdkTracerProvider::force_flush failed: {err}"))?;
    let finished = exporter
        .get_finished_spans()
        .map_err(|err| format!("InMemorySpanExporter::get_finished_spans failed: {err}"))?;

    let sdk_req = ExportTraceServiceRequest {
        resource_spans: group_spans_by_resource_and_scope(
            finished,
            &ResourceAttributesWithSchema::from(&sdk_resource),
        ),
    };
    let asup_req = traces_request("span-id-check", 0, OTEL_SCOPE_NAME, &asup_spans);

    let sdk_decoded = ExportTraceServiceRequest::decode(sdk_req.encode_to_vec().as_slice())
        .map_err(|err| format!("decode SDK trace request failed: {err}"))?;
    let asup_decoded = ExportTraceServiceRequest::decode(asup_req.encode_to_vec().as_slice())
        .map_err(|err| format!("decode asupersync trace request failed: {err}"))?;

    compare_exported_span_id_bytes(&asup_decoded, &sdk_decoded, vectors)
}

fn compare_exported_span_id_bytes(
    asup_req: &ExportTraceServiceRequest,
    sdk_req: &ExportTraceServiceRequest,
    expected_vectors: &[[u8; 8]],
) -> Result<(), String> {
    let extract = |req: &ExportTraceServiceRequest| -> Vec<(String, Vec<u8>)> {
        let mut rows: Vec<_> = req
            .resource_spans
            .iter()
            .flat_map(|rs| rs.scope_spans.iter())
            .flat_map(|ss| ss.spans.iter())
            .map(|span| (span.name.clone(), span.span_id.clone()))
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows
    };

    let ours = extract(asup_req);
    let theirs = extract(sdk_req);
    if ours.len() != expected_vectors.len() || theirs.len() != expected_vectors.len() {
        return Err(format!(
            "exported span count mismatch: expected={}, asupersync={}, sdk={}",
            expected_vectors.len(),
            ours.len(),
            theirs.len()
        ));
    }

    for (idx, ((lhs_name, lhs_id), (rhs_name, rhs_id))) in
        ours.iter().zip(theirs.iter()).enumerate()
    {
        if lhs_name != rhs_name {
            return Err(format!(
                "span[{idx}].name mismatch: asupersync='{lhs_name}', sdk='{rhs_name}'"
            ));
        }
        if lhs_id.len() != 8 || rhs_id.len() != 8 || lhs_id != rhs_id {
            return Err(format!(
                "span[{idx}] ('{lhs_name}').span_id mismatch: asupersync={lhs_id:02x?}, sdk={rhs_id:02x?}"
            ));
        }
    }
    Ok(())
}

fn run_deterministic_span_id_reference_suite() -> (usize, Vec<(String, String)>) {
    let mut passed = 0usize;
    let mut failures = Vec::new();

    for &(label, bytes, expected_valid) in DETERMINISTIC_SPAN_ID_VECTORS {
        match verify_deterministic_span_id_vector(label, bytes, expected_valid) {
            Ok(()) => {
                passed += 1;
                println!("  PASS deterministic_span_id[{label}]");
            }
            Err(err) => {
                failures.push((format!("deterministic_span_id[{label}]"), err));
            }
        }
    }

    let valid_vectors: Vec<[u8; 8]> = DETERMINISTIC_SPAN_ID_VECTORS
        .iter()
        .filter_map(|&(_, bytes, valid)| valid.then_some(bytes))
        .collect();
    match verify_reproducible_sdk_export_span_ids(&valid_vectors) {
        Ok(()) => {
            passed += 1;
            println!("  PASS deterministic_sdk_export_span_id_roundtrip");
        }
        Err(err) => {
            failures.push(("deterministic_sdk_export_span_id_roundtrip".to_owned(), err));
        }
    }

    (passed, failures)
}

fn main() {
    println!("=== OpenTelemetry Span ID Conformance & Randomness Guard ===\n");
    print_provenance_header();

    let mut failed_tests = Vec::new();

    println!("1) Deterministic 8-byte Span ID reference comparisons (pinned opentelemetry_sdk):");
    let (det_passed, det_failures) = run_deterministic_span_id_reference_suite();
    failed_tests.extend(det_failures);

    let test_cases = vec![
        SpanIdRandomnessTestCase {
            name: "small_sample",
            sample_size: 1000,
            description: "Small sample for quick validation",
        },
        SpanIdRandomnessTestCase {
            name: "medium_sample",
            sample_size: 5000,
            description: "Medium sample for statistical analysis",
        },
        SpanIdRandomnessTestCase {
            name: "large_sample",
            sample_size: 10000,
            description: "Large sample for independent distribution health",
        },
        SpanIdRandomnessTestCase {
            name: "fresh_generator_short_run",
            sample_size: 1000,
            description: "Fresh generator short run",
        },
        SpanIdRandomnessTestCase {
            name: "second_fresh_generator_short_run",
            sample_size: 1000,
            description: "Second fresh generator short run",
        },
        SpanIdRandomnessTestCase {
            name: "span_collision_detection",
            sample_size: 20000,
            description: "Large sample to detect span ID collisions",
        },
    ];

    println!(
        "\n2) Independent statistical health checks (independent RNG streams; never scored by byte equality):"
    );
    let mut health_passed = 0usize;
    for test_case in &test_cases {
        let our_span_ids = test_our_span_id_generation(test_case);
        let reference_span_ids = test_reference_span_id_generation(test_case);

        if let Err(error) =
            check_span_id_distribution_health(&our_span_ids, &reference_span_ids, test_case)
        {
            failed_tests.push((test_case.name.to_owned(), error));
        } else {
            health_passed += 1;
            println!(
                "  PASS {} ({}) - independent local + SDK health",
                test_case.name, test_case.description
            );
        }
    }
    test_span_id_randomness_properties(&mut failed_tests);

    // Explicit unproven/unrun SDK coverage: RandomIdGenerator exposes no public seed.
    let unproven_cases = vec![(
        "seeded_default_random_id_generator_parity",
        OTEL_SDK_SPAN_ID_PARITY_UNIMPLEMENTED,
    )];

    println!("\n3) Missing SDK Coverage (explicitly unproven/unrun):");
    for (name, reason) in &unproven_cases {
        println!("  UNPROVEN {name}: {reason}");
    }

    println!("\n=== Span ID Guard Summary ===");
    println!("Deterministic SDK Reference Passed: {det_passed}");
    println!("Independent Statistical Health Passed: {health_passed}");
    println!("Failed: {}", failed_tests.len());
    println!("Unrun / Unproven: {}", unproven_cases.len());
    if !failed_tests.is_empty() {
        for (name, error) in &failed_tests {
            println!("  FAIL {name}: {error}");
        }
    }
    println!("{}", final_status_line(failed_tests.len()));
    std::process::exit(exit_code_for_summary(failed_tests.len()));
}

fn final_status_line(local_failure_count: usize) -> String {
    if local_failure_count == 0 {
        format!("REFERENCE UNAVAILABLE - {OTEL_SDK_SPAN_ID_PARITY_UNIMPLEMENTED}")
    } else {
        format!(
            "LOCAL HEALTH CHECK FAILED - {local_failure_count} span ID sample health checks failed"
        )
    }
}

const fn exit_code_for_summary(_local_failure_count: usize) -> i32 {
    1
}

fn test_our_span_id_generation(test_case: &SpanIdRandomnessTestCase) -> Vec<SpanIdData> {
    let mut span_ids = Vec::with_capacity(test_case.sample_size);
    for _ in 0..test_case.sample_size {
        let span_id = AsupersyncSpanId::new_random();
        span_ids.push(SpanIdData::new(span_id.to_bytes()));
    }
    span_ids
}

fn test_reference_span_id_generation(test_case: &SpanIdRandomnessTestCase) -> Vec<SpanIdData> {
    let generator = RandomIdGenerator::default();
    let mut span_ids = Vec::with_capacity(test_case.sample_size);
    for _ in 0..test_case.sample_size {
        let span_id = generator.new_span_id();
        span_ids.push(SpanIdData::new(span_id.to_bytes()));
    }
    span_ids
}

fn span_id_hex_to_bytes(hex: &str) -> [u8; 8] {
    assert_eq!(hex.len(), 16, "span ID hex must be 16 chars");
    let mut bytes = [0u8; 8];
    for (idx, byte) in bytes.iter_mut().enumerate() {
        let offset = idx * 2;
        *byte = u8::from_str_radix(&hex[offset..offset + 2], 16).expect("span ID hex must parse");
    }
    bytes
}

/// Independently validate sample health on both RNG streams. Independent random
/// bytes are never compared for equality.
fn check_span_id_distribution_health(
    our_span_ids: &[SpanIdData],
    reference_span_ids: &[SpanIdData],
    _test_case: &SpanIdRandomnessTestCase,
) -> Result<(), String> {
    if our_span_ids.len() != reference_span_ids.len() {
        return Err(format!(
            "Sample size mismatch: our={}, reference={}",
            our_span_ids.len(),
            reference_span_ids.len()
        ));
    }

    let our_analysis = SpanIdRandomnessAnalysis::analyze(our_span_ids);
    let ref_analysis = SpanIdRandomnessAnalysis::analyze(reference_span_ids);

    for (label, analysis) in [
        ("asupersync", &our_analysis),
        ("opentelemetry-sdk", &ref_analysis),
    ] {
        if analysis.invalid_count != 0 {
            return Err(format!(
                "{label} generated {} invalid all-zero span IDs",
                analysis.invalid_count
            ));
        }

        let uniqueness_rate = analysis.unique_count as f64 / analysis.sample_size as f64;
        if uniqueness_rate < 0.99 {
            return Err(format!(
                "{label} uniqueness rate {uniqueness_rate:.4} is below 0.99"
            ));
        }
        if analysis.collision_count > analysis.sample_size / 100 {
            return Err(format!(
                "{label} collision count {} exceeds 1% of sample size {}",
                analysis.collision_count, analysis.sample_size
            ));
        }
        if analysis.entropy_mean < 2.8 {
            return Err(format!(
                "{label} entropy mean {:.3} is too low",
                analysis.entropy_mean
            ));
        }
    }

    Ok(())
}

fn test_span_id_randomness_properties(failed_tests: &mut Vec<(String, String)>) {
    let test_case = SpanIdRandomnessTestCase {
        name: "randomness_properties",
        sample_size: 10000,
        description: "General randomness property testing",
    };

    let span_ids = test_our_span_id_generation(&test_case);
    let analysis = SpanIdRandomnessAnalysis::analyze(&span_ids);

    let uniqueness_rate = analysis.unique_count as f64 / analysis.sample_size as f64;
    if uniqueness_rate < 0.99 {
        failed_tests.push((
            "span_uniqueness_rate".to_owned(),
            format!("Span ID uniqueness rate {uniqueness_rate:.4} is below 0.99"),
        ));
    }
    if analysis.invalid_count != 0 {
        failed_tests.push((
            "invalid_span_ids".to_owned(),
            format!("Too many invalid span IDs: {}", analysis.invalid_count),
        ));
    }
    if analysis.entropy_mean < 2.8 {
        failed_tests.push((
            "span_entropy_mean".to_owned(),
            format!("Span ID entropy {:.3} is too low", analysis.entropy_mean),
        ));
    }

    let chi_squared_values = analysis.chi_squared_uniformity();
    let critical_value = 300.0;
    let non_uniform_positions: Vec<_> = chi_squared_values
        .iter()
        .enumerate()
        .filter_map(|(pos, &chi_sq)| (chi_sq > critical_value).then_some((pos, chi_sq)))
        .collect();
    if non_uniform_positions.len() > 2 {
        failed_tests.push((
            "span_byte_uniformity".to_owned(),
            format!("Too many non-uniform span byte positions: {non_uniform_positions:?}"),
        ));
    }

    let mean_hamming = analysis.mean_hamming_distance();
    let expected_hamming = 32.0;
    if (mean_hamming - expected_hamming).abs() > 5.0 {
        failed_tests.push((
            "hamming_distance".to_owned(),
            format!(
                "Mean Hamming distance {mean_hamming:.1} deviates from expected {expected_hamming:.1}"
            ),
        ));
    }

    if analysis.entropy_std > 0.8 {
        failed_tests.push((
            "span_entropy_consistency".to_owned(),
            format!(
                "Span ID entropy standard deviation {:.3} is too high",
                analysis.entropy_std
            ),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_zero_and_nonzero_8_byte_span_ids_match_pinned_sdk() {
        let (passed, failures) = run_deterministic_span_id_reference_suite();
        assert!(
            failures.is_empty(),
            "deterministic span ID failures: {failures:?}"
        );
        assert_eq!(passed, DETERMINISTIC_SPAN_ID_VECTORS.len() + 1);
    }

    #[test]
    fn negative_control_detects_byte_order_reversal_in_exported_span_id() {
        let original = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let mut reversed = original;
        reversed.reverse();

        let mut span_ours = TestSpan::new("span_0", SpanKind::Internal);
        span_ours.context = SpanContext::new(
            OtelTraceId::from_bytes(FIXED_VALID_TRACE_BYTES),
            OtelSpanId::from_bytes(reversed),
            TraceFlags::SAMPLED,
            false,
            TraceState::default(),
        );
        span_ours.end_time = Some(span_ours.start_time + Duration::from_secs(1));

        let mut span_sdk = TestSpan::new("span_0", SpanKind::Internal);
        span_sdk.context = SpanContext::new(
            OtelTraceId::from_bytes(FIXED_VALID_TRACE_BYTES),
            OtelSpanId::from_bytes(original),
            TraceFlags::SAMPLED,
            false,
            TraceState::default(),
        );
        span_sdk.end_time = Some(span_sdk.start_time + Duration::from_secs(1));

        let req_ours = traces_request("svc", 0, OTEL_SCOPE_NAME, &[span_ours]);
        let req_sdk = traces_request("svc", 0, OTEL_SCOPE_NAME, &[span_sdk]);
        let err = compare_exported_span_id_bytes(&req_ours, &req_sdk, &[original])
            .expect_err("reversed byte order must fail comparison");
        assert!(
            err.contains("span_id mismatch"),
            "expected localized span_id mismatch, got: {err}"
        );
    }

    #[test]
    fn test_span_id_hex_to_bytes() {
        let bytes = span_id_hex_to_bytes("0001020304050607");
        assert_eq!(bytes, [0, 1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn test_span_id_data_validity_and_hamming_distance() {
        assert!(SpanIdData::new([1, 2, 3, 4, 5, 6, 7, 8]).is_valid());
        assert!(!SpanIdData::new([0; 8]).is_valid());
        assert_eq!(
            SpanIdData::new([0x00; 8]).hamming_distance(&SpanIdData::new([0xff; 8])),
            64
        );
    }

    #[test]
    fn test_independent_random_streams_pass_health_without_equality_scoring() {
        let test_case = SpanIdRandomnessTestCase {
            name: "unit_independent_health",
            sample_size: 1000,
            description: "Independent stream health",
        };
        let ours = test_our_span_id_generation(&test_case);
        let sdk = test_reference_span_id_generation(&test_case);
        assert!(ours.iter().all(SpanIdData::is_valid));
        assert!(sdk.iter().all(SpanIdData::is_valid));
        assert_ne!(ours, sdk, "independent RNG streams must not be identical");
        check_span_id_distribution_health(&ours, &sdk, &test_case)
            .expect("independent health checks pass without comparing random bytes for equality");
    }

    #[test]
    fn source_no_longer_claims_exact_sdk_randomness_parity() {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/bin/otel_span_id_randomness_conformance.rs"
        ));
        let forbidden_claims = [
            concat!(
                "identical randomness distribution compared to ",
                "opentelemetry-sdk"
            ),
            concat!("same ", "RNG"),
            concat!("Span ID generation is ", "conformant"),
            concat!("RNG distribution matches ", "opentelemetry-sdk exactly"),
        ];

        for forbidden in forbidden_claims {
            assert!(
                !source.contains(forbidden),
                "stale exact SDK parity claim remained: {forbidden}"
            );
        }
        assert!(source.contains("OTEL_SDK_SPAN_ID_PARITY_UNIMPLEMENTED"));
    }

    #[test]
    fn guard_keeps_missing_sdk_rng_coverage_unproven() {
        let status = final_status_line(0);
        assert!(status.contains("REFERENCE UNAVAILABLE"));
        assert!(status.contains(OTEL_SDK_SPAN_ID_PARITY_UNIMPLEMENTED));
        assert_eq!(exit_code_for_summary(0), 1);

        let fail_status = final_status_line(3);
        assert!(fail_status.contains("LOCAL HEALTH CHECK FAILED"));
        assert_eq!(exit_code_for_summary(3), 1);
    }
}
