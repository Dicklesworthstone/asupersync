//! Regression, wire-protobuf, and multi-worker stress tests for asupersync-bi2462.226:
//! 1. Out-of-order `task_completed` arriving before `task_spawned` (as happens on
//!    multi-worker runtimes where `inject_ready` precedes `spawn_effects.dispatch()`)
//!    must NOT poison `OwnedOtlpMetrics` or leave `OtelMetrics`'s
//!    `asupersync.tasks.active` gauge stuck at 1 forever.
//! 2. `OtelMetrics::with_exporter_and_resource_detection` and
//!    `OtelMetrics::with_provider_builder_and_resource_detection` attach OTLP-merged
//!    resource attributes (`programmatic > OTEL_SERVICE_NAME >
//!    OTEL_RESOURCE_ATTRIBUTES > defaults`) to exported OTLP protobuf requests.
//! 3. 1,000,000 empty tasks across 8 worker threads, while another thread exports,
//!    end with active gauge == 0, `rejected_updates() == 0`, and a live export, for
//!    `OwnedOtlpMetrics` and for `OtelMetrics` on an SDK provider (`E2E-OBS-02`).
//!
//! `E2E-OBS-01`, the same resource at the official collector, is in
//! `tests/otlp_metrics_request_golden.rs`.

#![cfg(feature = "metrics")]
#![recursion_limit = "256"]

use asupersync::Cx;
use asupersync::observability::otel::{
    OtlpHttpConfigBuilder, OtlpSdkHttpMetricExporter, QueuedOtlpHttpExporter,
};
use asupersync::observability::{
    MetricsConfig, MetricsProvider, OtelMetrics, OutcomeKind, OwnedOtlpMetrics,
    OwnedOtlpMetricsConfig,
};
use asupersync::runtime::RuntimeBuilder;
use asupersync::types::{CancelKind, RegionId, TaskId};
use opentelemetry::metrics::MeterProvider;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value;
use opentelemetry_proto::tonic::metrics::v1::{metric, number_data_point};
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData as SdkMetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use prost::Message as _;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

const RESOURCE_CHILD_ENV: &str = "ASUPERSYNC_BI2462_226_RESOURCE_CHILD";

/// Wrapper `MetricsProvider` that deterministically triggers the exact race
/// between `inject_ready` and `spawn_effects.dispatch()`: when armed,
/// `task_spawned` blocks (with a bounded timeout) until `task_completed` for
/// the same task has already been forwarded to the inner provider.
struct ReversingMetricsProvider<P> {
    inner: Arc<P>,
    arm_reverse: Arc<AtomicBool>,
    gate: Arc<(Mutex<Option<TaskId>>, Condvar)>,
}

impl<P> ReversingMetricsProvider<P> {
    fn new(inner: Arc<P>, arm_reverse: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            arm_reverse,
            gate: Arc::new((Mutex::new(None), Condvar::new())),
        }
    }
}

impl<P: MetricsProvider> MetricsProvider for ReversingMetricsProvider<P> {
    fn task_spawned(&self, region_id: RegionId, task_id: TaskId) {
        if self.arm_reverse.swap(false, Ordering::AcqRel) {
            let (lock, cv) = &*self.gate;
            let guard = lock.lock().unwrap();
            let _ = cv.wait_timeout_while(guard, Duration::from_secs(2), |completed| {
                *completed != Some(task_id)
            });
        }
        self.inner.task_spawned(region_id, task_id);
    }

    fn task_completed(&self, task_id: TaskId, outcome: OutcomeKind, duration: Duration) {
        self.inner.task_completed(task_id, outcome, duration);
        let (lock, cv) = &*self.gate;
        *lock.lock().unwrap() = Some(task_id);
        cv.notify_all();
    }

    fn region_created(&self, region_id: RegionId, parent: Option<RegionId>) {
        self.inner.region_created(region_id, parent);
    }

    fn region_closed(&self, region_id: RegionId, lifetime: Duration) {
        self.inner.region_closed(region_id, lifetime);
    }

    fn cancellation_requested(&self, region_id: RegionId, kind: CancelKind) {
        self.inner.cancellation_requested(region_id, kind);
    }

    fn drain_completed(&self, region_id: RegionId, duration: Duration) {
        self.inner.drain_completed(region_id, duration);
    }

    fn deadline_set(&self, region_id: RegionId, duration: Duration) {
        self.inner.deadline_set(region_id, duration);
    }

    fn deadline_exceeded(&self, region_id: RegionId) {
        self.inner.deadline_exceeded(region_id);
    }

    fn obligation_created(&self, region_id: RegionId) {
        self.inner.obligation_created(region_id);
    }

    fn obligation_discharged(&self, region_id: RegionId) {
        self.inner.obligation_discharged(region_id);
    }

    fn obligation_leaked(&self, region_id: RegionId) {
        self.inner.obligation_leaked(region_id);
    }

    fn scheduler_tick(&self, tasks_polled: usize, duration: Duration) {
        self.inner.scheduler_tick(tasks_polled, duration);
    }

    fn deadline_warning(&self, task_type: &str, reason: &'static str, remaining: Duration) {
        self.inner.deadline_warning(task_type, reason, remaining);
    }

    fn deadline_violation(&self, task_type: &str, over_by: Duration) {
        self.inner.deadline_violation(task_type, over_by);
    }

    fn deadline_remaining(&self, task_type: &str, remaining: Duration) {
        self.inner.deadline_remaining(task_type, remaining);
    }

    fn checkpoint_interval(&self, task_type: &str, interval: Duration) {
        self.inner.checkpoint_interval(task_type, interval);
    }

    fn task_stuck_detected(&self, task_type: &str) {
        self.inner.task_stuck_detected(task_type);
    }

    fn record_panic(&self, location: &'static str) {
        self.inner.record_panic(location);
    }
}

fn find_owned_gauge(encoded: &[Vec<u8>], name: &str) -> Option<i64> {
    for blob in encoded {
        let req = ExportMetricsServiceRequest::decode(blob.as_slice())
            .expect("decode owned OTLP metrics request with opentelemetry-proto");
        for rm in &req.resource_metrics {
            for sm in &rm.scope_metrics {
                for m in &sm.metrics {
                    if m.name == name
                        && let Some(metric::Data::Gauge(g)) = &m.data
                        && let Some(dp) = g.data_points.first()
                        && let Some(number_data_point::Value::AsInt(v)) = dp.value
                    {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

fn find_owned_counter_sum(encoded: &[Vec<u8>], name: &str) -> i64 {
    let mut total = 0i64;
    for blob in encoded {
        let req = ExportMetricsServiceRequest::decode(blob.as_slice())
            .expect("decode owned OTLP metrics request with opentelemetry-proto");
        for rm in &req.resource_metrics {
            for sm in &rm.scope_metrics {
                for m in &sm.metrics {
                    if m.name == name
                        && let Some(metric::Data::Sum(s)) = &m.data
                    {
                        for dp in &s.data_points {
                            if let Some(number_data_point::Value::AsInt(v)) = dp.value {
                                total += v;
                            }
                        }
                    }
                }
            }
        }
    }
    total
}

#[test]
fn reversed_task_lifecycle_does_not_poison_owned_otlp_metrics() {
    let owned = Arc::new(
        OwnedOtlpMetrics::try_new(OwnedOtlpMetricsConfig::new(1_000))
            .expect("valid owned otlp config"),
    );
    let arm = Arc::new(AtomicBool::new(false));
    let wrapper = ReversingMetricsProvider::new(Arc::clone(&owned), Arc::clone(&arm));

    let rt = RuntimeBuilder::multi_thread()
        .worker_threads(2)
        .metrics(wrapper)
        .build()
        .expect("build multi-thread runtime");

    arm.store(true, Ordering::Release);
    let h = rt.handle().spawn(async { 42_u8 });
    assert_eq!(rt.block_on(h), 42);

    let encoded = owned
        .collect(2_000, &[])
        .expect("reversed (-1, +1) task callback order must NOT poison OwnedOtlpMetrics::collect");
    assert_eq!(
        find_owned_gauge(&encoded, "asupersync.tasks.active"),
        Some(0),
        "active tasks gauge must return to 0 after reversed (-1, +1) pair"
    );
    assert_eq!(owned.rejected_updates(), 0);
    assert!(
        owned.negative_gauge_observations() >= 1,
        "expected >= 1 transient negative gauge observation, got {}",
        owned.negative_gauge_observations()
    );

    // Direct mid-reversal check: while signed sum is -1, exported gauge clamps to 0
    // and collect() stays alive; subsequent +1 restores signed sum to 0.
    let direct = OwnedOtlpMetrics::try_new(OwnedOtlpMetricsConfig::new(1_000))
        .expect("valid owned otlp config");
    direct.task_completed(TaskId::testing_default(), OutcomeKind::Ok, Duration::ZERO);
    let mid = direct
        .collect(2_000, &[])
        .expect("transient negative gauge must clamp to 0 without terminating export");
    assert_eq!(find_owned_gauge(&mid, "asupersync.tasks.active"), Some(0));
    assert_eq!(direct.negative_gauge_observations(), 1);
    assert_eq!(direct.rejected_updates(), 0);

    direct.task_spawned(RegionId::testing_default(), TaskId::testing_default());
    let after = direct
        .collect(3_000, &[])
        .expect("subsequent spawn must reconcile signed sum back to 0");
    assert_eq!(find_owned_gauge(&after, "asupersync.tasks.active"), Some(0));
    assert_eq!(direct.rejected_updates(), 0);
}

#[test]
fn reversed_task_lifecycle_does_not_stick_sdk_active_tasks_gauge() {
    let exporter = InMemoryMetricExporter::default();
    let reader = PeriodicReader::builder(exporter.clone()).build();
    let provider = SdkMeterProvider::builder().with_reader(reader).build();
    let otel = Arc::new(OtelMetrics::new(provider.meter("asupersync")));
    let arm = Arc::new(AtomicBool::new(false));
    let wrapper = ReversingMetricsProvider::new(Arc::clone(&otel), Arc::clone(&arm));

    let rt = RuntimeBuilder::multi_thread()
        .worker_threads(2)
        .metrics(wrapper)
        .build()
        .expect("build multi-thread runtime");

    arm.store(true, Ordering::Release);
    let h = rt.handle().spawn(async { 7_u8 });
    assert_eq!(rt.block_on(h), 7);

    provider.force_flush().expect("flush sdk provider");
    let finished = exporter.get_finished_metrics().expect("get finished");
    let mut active_val = None;
    for rm in &finished {
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                if m.name() == "asupersync.tasks.active"
                    && let AggregatedMetrics::U64(SdkMetricData::Gauge(g)) = m.data()
                    && let Some(dp) = g.data_points().next()
                {
                    active_val = Some(dp.value());
                }
            }
        }
    }
    assert_eq!(
        active_val,
        Some(0),
        "SDK active tasks gauge must return to 0 (not stay stuck at 1) after reversed (-1, +1) pair"
    );
    assert!(
        otel.negative_gauge_observations() >= 1,
        "expected >= 1 transient negative gauge observation on OtelMetrics"
    );
    let _ = provider.shutdown();
}

fn read_http_request_body(stream: &mut std::net::TcpStream) -> Vec<u8> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut buf).expect("read http headers");
        assert!(n > 0, "unexpected EOF reading OTLP HTTP headers");
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let header_text = String::from_utf8_lossy(&raw[..header_end]);
    let content_len: usize = header_text
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .expect("Content-Length header present");
    while raw.len() < header_end + content_len {
        let n = stream.read(&mut buf).expect("read http body");
        assert!(n > 0, "unexpected EOF reading OTLP HTTP body");
        raw.extend_from_slice(&buf[..n]);
    }
    let body = raw[header_end..header_end + content_len].to_vec();
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .expect("write 200 OK");
    body
}

#[test]
fn sdk_with_exporter_and_resource_detection_exports_priority_ordered_protobuf_over_http() {
    // Re-exec this single test in a child process with isolated OTLP env vars so
    // the test avoids process-global env mutation and stays 100% safe Rust.
    if std::env::var_os(RESOURCE_CHILD_ENV).is_none() {
        let exe = std::env::current_exe().expect("current test executable");
        let output = std::process::Command::new(exe)
            .arg("--exact")
            .arg("sdk_with_exporter_and_resource_detection_exports_priority_ordered_protobuf_over_http")
            .arg("--nocapture")
            .env(RESOURCE_CHILD_ENV, "1")
            .env(
                "OTEL_RESOURCE_ATTRIBUTES",
                "service.name=from-env-attrs,env.only=env-val,shared.key=env-shared",
            )
            .env("OTEL_SERVICE_NAME", "from-otel-service-name")
            .output()
            .expect("spawn isolated OTLP env child test");
        assert!(
            output.status.success(),
            "isolated OTLP resource test child failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }

    // Start a loopback OTLP HTTP collector that captures raw protobuf POST bodies
    // across both force_flush() and provider.shutdown().
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback collector");
    let addr = listener.local_addr().expect("collector addr");
    listener.set_nonblocking(true).expect("set nonblocking");
    let stop_collector = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop_collector);
    let captured_bodies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured_bodies);
    let collector = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let body = read_http_request_body(&mut stream);
                    captured_srv.lock().unwrap().push(body);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let endpoint = format!("http://{addr}/v1/metrics");
    let cfg = OtlpHttpConfigBuilder::new(endpoint)
        .with_timeout(Duration::from_secs(5))
        .with_retry_config(1, Duration::from_millis(10), Duration::from_millis(10))
        .build()
        .expect("valid OTLP HTTP config");
    let queue = QueuedOtlpHttpExporter::new(cfg.clone(), cfg.clone(), cfg);

    let rt = RuntimeBuilder::multi_thread()
        .worker_threads(2)
        .build()
        .expect("build runtime");
    let queue_for_sdk = queue.clone();

    rt.block_on(async {
        let cx = Cx::current().expect("current Cx");
        let mut service = queue
            .spawn_queued(&cx)
            .await
            .expect("spawn queued exporter");

        let sdk_thread = std::thread::spawn(move || {
            let exporter = OtlpSdkHttpMetricExporter::new(queue_for_sdk);
            let mut programmatic = HashMap::new();
            programmatic.insert("shared.key".to_string(), "programmatic-shared".to_string());
            programmatic.insert("programmatic.only".to_string(), "prog-val".to_string());

            let (otel, provider) = OtelMetrics::with_exporter_and_resource_detection(
                exporter,
                Some(programmatic),
                MetricsConfig::default(),
            );
            otel.task_spawned(RegionId::testing_default(), TaskId::testing_default());
            otel.task_completed(
                TaskId::testing_default(),
                OutcomeKind::Ok,
                Duration::from_millis(2),
            );
            provider.force_flush().expect("force flush sdk provider");
            provider.shutdown().expect("shutdown sdk provider");
        });
        sdk_thread.join().expect("sdk thread must not panic");
        service.begin_drain();
        let _ = service.join(&cx).await;
    });

    stop_collector.store(true, Ordering::Release);
    collector.join().expect("collector thread");
    let bodies = captured_bodies.lock().unwrap();
    assert!(
        !bodies.is_empty(),
        "loopback collector must receive at least one OTLP protobuf metrics request"
    );

    let decoded = ExportMetricsServiceRequest::decode(bodies[0].as_slice())
        .expect("decode OTLP HTTP protobuf with opentelemetry-proto");
    let resource = decoded.resource_metrics[0]
        .resource
        .as_ref()
        .expect("Resource present in exported ResourceMetrics");
    let attrs: BTreeMap<String, String> = resource
        .attributes
        .iter()
        .filter_map(|kv| {
            let val = match kv.value.as_ref()?.value.as_ref()? {
                any_value::Value::StringValue(s) => s.clone(),
                _ => return None,
            };
            Some((kv.key.clone(), val))
        })
        .collect();

    // Verify exact OTLP priority order in the wire protobuf:
    // programmatic > OTEL_SERVICE_NAME > OTEL_RESOURCE_ATTRIBUTES > defaults
    assert_eq!(
        attrs.get("telemetry.sdk.name").map(String::as_str),
        Some("asupersync"),
        "default attribute missing: {attrs:?}"
    );
    assert_eq!(
        attrs.get("service.name").map(String::as_str),
        Some("from-otel-service-name"),
        "OTEL_SERVICE_NAME must override OTEL_RESOURCE_ATTRIBUTES service.name: {attrs:?}"
    );
    assert_eq!(
        attrs.get("env.only").map(String::as_str),
        Some("env-val"),
        "OTEL_RESOURCE_ATTRIBUTES entry missing: {attrs:?}"
    );
    assert_eq!(
        attrs.get("shared.key").map(String::as_str),
        Some("programmatic-shared"),
        "programmatic attribute must override OTEL_RESOURCE_ATTRIBUTES: {attrs:?}"
    );
    assert_eq!(
        attrs.get("programmatic.only").map(String::as_str),
        Some("prog-val"),
        "programmatic-only attribute missing: {attrs:?}"
    );

    // Also verify programmatic `service.name` overrides `OTEL_SERVICE_NAME` via provider-builder constructor.
    let mem = InMemoryMetricExporter::default();
    let reader = PeriodicReader::builder(mem.clone()).build();
    let mut prog_override = HashMap::new();
    prog_override.insert("service.name".to_string(), "programmatic-svc".to_string());
    let (otel2, provider2) = OtelMetrics::with_provider_builder_and_resource_detection(
        SdkMeterProvider::builder().with_reader(reader),
        Some(prog_override),
        MetricsConfig::default(),
    );
    otel2.task_spawned(RegionId::testing_default(), TaskId::testing_default());
    provider2.force_flush().expect("flush reader provider");
    let finished = mem.get_finished_metrics().expect("get finished");
    let svc2 = finished.iter().find_map(|rm| {
        rm.resource()
            .get(&opentelemetry::Key::new("service.name"))
            .map(|v| v.as_str().into_owned())
    });
    assert_eq!(svc2.as_deref(), Some("programmatic-svc"));
    let _ = provider2.shutdown();
}

const TOTAL_TASKS: u32 = 1_000_000;

/// One line for the companion suite of `asupersync-bi2462.294.8`.
fn row(step: &str, expected: &str, observed: &str, fields: &str, started: std::time::Instant) {
    let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
    println!(
        "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.226\",\
         \"scenario_id\":\"E2E-OBS-02\",\"step\":\"{step}\",\"commit\":\"{commit}\",{fields}\
         \"expected_outcome\":\"{expected}\",\"observed_outcome\":\"{observed}\",\
         \"duration_ms\":{}}}",
        started.elapsed().as_millis()
    );
}

/// Runs a million empty tasks on eight workers. Another thread exports as long as they run.
/// Returns how often it did.
fn run_a_million_tasks<P: MetricsProvider>(metrics: Arc<P>, export: impl Fn() + Sync) -> u64 {
    const BATCH_SIZE: u32 = 1_000;

    /// Ends the export thread, after a panic too.
    struct Stop<'a>(&'a AtomicBool);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let rt = RuntimeBuilder::multi_thread()
        .worker_threads(8)
        .metrics(ReversingMetricsProvider::new(
            metrics,
            Arc::new(AtomicBool::new(false)),
        ))
        .build()
        .expect("build 8-worker runtime");
    let handle = rt.handle();
    let stopped = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let stop = Stop(&stopped);
        let exporting = scope.spawn(|| {
            let mut exports = 0;
            while !stopped.load(Ordering::Acquire) {
                export();
                exports += 1;
                std::thread::sleep(Duration::from_millis(1));
            }
            exports
        });
        rt.block_on(async {
            let mut batch = Vec::new();
            for _ in 0..(TOTAL_TASKS / BATCH_SIZE) {
                for _ in 0..BATCH_SIZE {
                    batch.push(handle.spawn(async {}));
                }
                for h in batch.drain(..) {
                    h.await;
                }
            }
        });
        drop(stop);
        exporting.join().expect("the export stays alive")
    })
}

#[test]
fn one_million_empty_tasks_on_eight_workers_leaves_active_gauge_zero_and_export_alive() {
    let started = std::time::Instant::now();
    let owned = Arc::new(
        OwnedOtlpMetrics::try_new(OwnedOtlpMetricsConfig::new(1_000))
            .expect("valid owned otlp config"),
    );
    let exports = run_a_million_tasks(Arc::clone(&owned), || {
        owned
            .collect(2_000, &[])
            .expect("OwnedOtlpMetrics::collect stays alive under load");
    });

    let encoded = owned
        .collect(3_000, &[])
        .expect("1,000,000 empty tasks on 8 workers must keep OwnedOtlpMetrics::collect alive");
    let active = find_owned_gauge(&encoded, "asupersync.tasks.active");
    let spawned = find_owned_counter_sum(&encoded, "asupersync.tasks.spawned");
    let completed = find_owned_counter_sum(&encoded, "asupersync.tasks.completed");
    let rejected = owned.rejected_updates();
    row(
        "OwnedOtlpMetrics: a million tasks on eight workers while it exports",
        "active Some(0), 0 rejected",
        &format!("active {active:?}, {rejected} rejected"),
        &format!(
            "\"spawned\":{spawned},\"completed\":{completed},\"exports\":{exports},\
             \"negative_seen\":{},",
            owned.negative_gauge_observations()
        ),
        started,
    );

    assert_eq!(active, Some(0), "active tasks gauge must settle to 0");
    assert_eq!(rejected, 0, "must have zero rejected updates");
    assert!(exports >= 10, "only {exports} exports during the run");
    assert!(
        spawned >= i64::from(TOTAL_TASKS),
        "expected >= {TOTAL_TASKS} spawned tasks, got {spawned}"
    );
    assert!(
        completed >= i64::from(TOTAL_TASKS),
        "expected >= {TOTAL_TASKS} completed tasks, got {completed}"
    );
}

#[test]
fn one_million_empty_tasks_on_eight_workers_leaves_the_sdk_gauge_zero_and_export_alive() {
    let started = std::time::Instant::now();
    let exporter = InMemoryMetricExporter::default();
    let reader = PeriodicReader::builder(exporter.clone()).build();
    let provider = SdkMeterProvider::builder().with_reader(reader).build();
    let otel = Arc::new(OtelMetrics::new(provider.meter("asupersync")));
    let exports = run_a_million_tasks(Arc::clone(&otel), || {
        provider
            .force_flush()
            .expect("the SDK export stays alive under load");
        exporter.reset();
    });

    provider.force_flush().expect("flush sdk provider");
    let finished = exporter.get_finished_metrics().expect("get finished");
    let (mut active, mut spawned) = (None, 0);
    for metric in finished
        .iter()
        .flat_map(|export| export.scope_metrics())
        .flat_map(|scope| scope.metrics())
    {
        match (metric.name(), metric.data()) {
            ("asupersync.tasks.active", AggregatedMetrics::U64(SdkMetricData::Gauge(gauge))) => {
                active = gauge.data_points().next().map(|point| point.value());
            }
            ("asupersync.tasks.spawned", AggregatedMetrics::U64(SdkMetricData::Sum(sum))) => {
                spawned = sum.data_points().map(|point| point.value()).sum();
            }
            _ => {}
        }
    }
    row(
        "OtelMetrics on an SDK provider: a million tasks on eight workers while it exports",
        "active Some(0)",
        &format!("active {active:?}"),
        &format!(
            "\"spawned\":{spawned},\"exports\":{exports},\"negative_seen\":{},",
            otel.negative_gauge_observations()
        ),
        started,
    );

    assert_eq!(active, Some(0), "active tasks gauge must settle to 0");
    assert!(exports >= 10, "only {exports} exports during the run");
    assert!(
        spawned >= u64::from(TOTAL_TASKS),
        "expected >= {TOTAL_TASKS} spawned tasks, got {spawned}"
    );
    let _ = provider.shutdown();
}
