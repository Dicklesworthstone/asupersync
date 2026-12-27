//! What the resource pressure policies of an application do to its runtime.
//!
//! E2E-OBS-04 puts a made-up resource under pressure, looks at every effect while the pressure
//! lasts and after it ends, and compares the counters with the effects. E2E-OBS-03 gives a
//! process more to do than its memory limit allows, with a policy and without one.
//!
//! Each step prints a row behind `E2E_ROW `, one JSON object. Suite: asupersync-bi2462.294.8,
//! `scripts/run_telemetry_compat_e2e.sh`.

#![cfg(not(target_arch = "wasm32"))]

use asupersync::Cx;
use asupersync::cx::{ChildRegion, ChildRegionSpec};
use asupersync::runtime::resource_monitor::{
    DegradationLevel, DegradationPolicy, PolicyAction, RegionPriority, ResourceMeasurement,
    ResourceMonitor, ResourceType, TriggerConfig,
};
use asupersync::runtime::{Runtime, RuntimeBuilder, SpawnError};
use asupersync::types::{CancelKind, CancelReason};
use serde_json::{Value, json};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often the runtime under test samples, the shortest interval there is.
const CYCLE: Duration = Duration::from_millis(100);
/// How long a step waits for something that must happen.
const PATIENCE: Duration = Duration::from_secs(20);
/// The most threads of the blocking pool, and a quarter of them.
const THREADS: usize = 8;
const QUARTER: usize = 2;

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

/// A scenario, and which of its steps failed so far.
struct Run {
    scenario: &'static str,
    test: &'static str,
    failed: Vec<String>,
}

impl Run {
    const fn new(scenario: &'static str, test: &'static str) -> Self {
        Self {
            scenario,
            test,
            failed: Vec::new(),
        }
    }

    /// Prints the row of a step. `work` gives what else belongs into it. A step that fails does
    /// not keep the others from being tried.
    fn step(&mut self, step: &str, work: impl FnOnce() -> Value) {
        let began = Instant::now();
        let done = catch_unwind(AssertUnwindSafe(work));
        let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
        let mut row = json!({
            "schema_version": 1,
            "bead_id": "asupersync-bi2462.227",
            "scenario_id": self.scenario,
            "test": self.test,
            "step": step,
            "expected_outcome": "passed",
            "observed_outcome": if done.is_ok() { "passed" } else { "failed" },
            "duration_ms": u64::try_from(began.elapsed().as_millis()).unwrap(),
            "replay_pointer":
                format!("E2E_BASE={commit} scripts/run_telemetry_compat_e2e.sh {}", self.test),
            "commit": commit,
        });
        match done {
            Ok(Value::Object(facts)) => row.as_object_mut().unwrap().extend(facts),
            Ok(_) => {}
            Err(panic) => {
                let text = panic.downcast_ref::<String>().cloned();
                let text = text.or_else(|| panic.downcast_ref::<&str>().map(|&text| text.into()));
                let text = text.unwrap_or_else(|| "a panic without a text".to_owned());
                self.failed.push(format!("{step}: {text}"));
                row["error"] = text.into();
            }
        }
        println!("E2E_ROW {row}");
    }

    fn end(self) {
        assert!(self.failed.is_empty(), "{}", self.failed.join("\n"));
    }
}

/// Waits until `is_so`, or fails after [`PATIENCE`].
fn wait_until(what: &str, mut is_so: impl FnMut() -> bool) {
    let began = Instant::now();
    while !is_so() {
        assert!(began.elapsed() < PATIENCE, "not in {PATIENCE:?}: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

// ---------------------------------------------------------------------------
// E2E-OBS-04
// ---------------------------------------------------------------------------

/// The resource that a step puts under pressure.
fn load() -> ResourceType {
    ResourceType::Custom("e2e load".to_owned())
}

/// A program with a runtime that samples every [`CYCLE`].
struct Program {
    runtime: Runtime,
    monitor: Arc<ResourceMonitor>,
}

impl Program {
    /// Only [`load`] can put this program under pressure. The probes of the machine are off, or a
    /// busy one would decide the test.
    fn start() -> Self {
        let runtime = RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .blocking_threads(1, THREADS)
            .resource_sampling(CYCLE)
            .build()
            .unwrap();
        let monitor = runtime.resource_monitor();
        let of_the_machine = [
            ResourceType::Memory,
            ResourceType::FileDescriptors,
            ResourceType::CpuLoad,
            ResourceType::NetworkConnections,
            ResourceType::Task,
        ];
        let register = |resource: &ResourceType, enabled| {
            let config = TriggerConfig {
                enabled,
                cooldown: Duration::ZERO,
                ..TriggerConfig::default_for_resource(resource)
            };
            let engine = monitor.engine();
            engine
                .register_resource_type(resource.clone(), config)
                .unwrap();
        };
        for resource in &of_the_machine {
            register(resource, false);
        }
        register(&load(), true);
        let pressure = monitor.pressure();
        wait_until("the machine's own levels are gone", || {
            for resource in &of_the_machine {
                pressure.update_degradation_level(resource.clone(), DegradationLevel::None);
            }
            // A cycle that had begun before may still write one.
            std::thread::sleep(CYCLE * 2);
            pressure.composite_degradation_level() == DegradationLevel::None
        });
        Self { runtime, monitor }
    }

    fn with_policy(action: PolicyAction) -> Self {
        let program = Self::start();
        program.add_policy(load(), action);
        program
    }

    fn add_policy(&self, resource_type: ResourceType, action: PolicyAction) {
        self.monitor.engine().add_policy(DegradationPolicy {
            resource_type,
            trigger_level: DegradationLevel::Emergency,
            action,
        });
    }

    /// Uses `percent` of the load, and waits until the sampler has noticed.
    fn use_load(&self, percent: u64, expected: DegradationLevel) {
        let pressure = self.monitor.pressure();
        pressure.update_measurement(load(), ResourceMeasurement::new(percent, 75, 90, 100));
        wait_until("the sampler has noticed the load", || {
            pressure.get_degradation_level(&load()) == expected
        });
    }

    fn press(&self) {
        self.use_load(97, DegradationLevel::Emergency);
    }

    fn relax(&self) {
        self.use_load(10, DegradationLevel::None);
    }

    /// Several cycles go by: the sampler's, and three that are certain to be complete.
    fn let_cycles_pass(&self) {
        std::thread::sleep(CYCLE * 3);
        for _ in 0..3 {
            self.monitor.process_current_state().unwrap();
        }
    }

    /// Regions cancelled, regions paused and requests rejected, as the runtime reports them.
    fn counters(&self) -> (u64, u64, u64) {
        let stats = self.monitor.engine().stats();
        (
            stats.regions_cancelled,
            stats.regions_paused,
            stats.requests_rejected,
        )
    }

    /// Whether `try_spawn` admits a task. An admitted one must also run.
    fn admits_root_task(&self) -> bool {
        match self.runtime.handle().try_spawn(async { 7 }) {
            Ok(task) => {
                assert_eq!(self.runtime.block_on(task), 7);
                true
            }
            Err(SpawnError::RegionAtCapacity { .. }) => false,
            Err(other) => panic!("another refusal: {other}"),
        }
    }
}

/// An open child region with one task that runs until it is cancelled.
struct Occupied {
    region: ChildRegion,
    ended: Arc<Mutex<Option<CancelReason>>>,
}

impl Occupied {
    fn open(program: &Program, priority: RegionPriority) -> Self {
        let ended = Arc::new(Mutex::new(None));
        let end = Arc::clone(&ended);
        let region = program.runtime.block_on(async move {
            let root = Cx::current().unwrap();
            let spec = ChildRegionSpec::inherit().with_priority(priority);
            let region = root.open_child_region(spec).await.unwrap();
            let task = region.cx().spawn(move |cx: Cx| async move {
                while !cx.is_cancel_requested() {
                    asupersync::time::sleep(cx.now(), Duration::from_millis(5)).await;
                }
                *end.lock().unwrap() = cx.cancel_reason();
            });
            drop(task.unwrap());
            region
        });
        Self { region, ended }
    }

    fn end(&self) -> Option<CancelReason> {
        self.ended.lock().unwrap().clone()
    }

    fn close(self, program: &Program) {
        let _ = self.region.cancel(CancelReason::user("the step is over"));
        let _ = program.runtime.block_on(self.region.close());
    }
}

/// Jobs that keep a thread each until this is dropped.
struct Jobs {
    running: Arc<AtomicUsize>,
    over: Arc<AtomicBool>,
}

impl Jobs {
    fn submit(program: &Program, count: usize) -> Self {
        let running = Arc::new(AtomicUsize::new(0));
        let over = Arc::new(AtomicBool::new(false));
        for _ in 0..count {
            let (running, over) = (Arc::clone(&running), Arc::clone(&over));
            let job = program.runtime.spawn_blocking(move || {
                running.fetch_add(1, Ordering::SeqCst);
                while !over.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            });
            drop(job.expect("the runtime has a blocking pool"));
        }
        Self { running, over }
    }

    fn running(&self) -> usize {
        self.running.load(Ordering::SeqCst)
    }
}

impl Drop for Jobs {
    fn drop(&mut self) {
        self.over.store(true, Ordering::SeqCst);
    }
}

/// E2E-OBS-04. Before the repair, `CancelRegions` and `RejectNewWork` added one to a counter when
/// a level changed, also on the way down, and `ReduceLimits` did nothing at all.
#[test]
fn e2e_obs_04_each_policy_has_its_effect_while_the_pressure_lasts() {
    let mut run = Run::new(
        "E2E-OBS-04",
        "e2e_obs_04_each_policy_has_its_effect_while_the_pressure_lasts",
    );

    run.step("new root tasks are refused, then admitted again", || {
        let program = Program::with_policy(PolicyAction::RejectNewWork(RegionPriority::Normal));
        assert!(program.admits_root_task(), "refused without any pressure");
        let over = Arc::new(AtomicBool::new(false));
        let admitted_before = {
            let over = Arc::clone(&over);
            program.runtime.handle().spawn(async move {
                while !over.load(Ordering::SeqCst) {
                    asupersync::time::sleep(asupersync::time::wall_now(), CYCLE).await;
                }
                11
            })
        };

        program.press();
        let mut refused = 0;
        wait_until("a root task is refused", || {
            let admitted = program.admits_root_task();
            refused += u64::from(!admitted);
            !admitted
        });
        for _ in 0..20 {
            assert!(!program.admits_root_task(), "admitted under pressure");
            refused += 1;
        }
        // What cannot report a refusal goes on, and so does what runs already.
        let handle = program.runtime.handle();
        assert_eq!(program.runtime.block_on(handle.spawn(async { 8 })), 8);
        assert_eq!(program.runtime.block_on(async { 9 }), 9);
        over.store(true, Ordering::SeqCst);
        assert_eq!(program.runtime.block_on(admitted_before), 11);

        program.relax();
        wait_until("root tasks are admitted again", || {
            let admitted = program.admits_root_task();
            refused += u64::from(!admitted);
            admitted
        });
        assert_eq!(program.counters(), (0, 0, refused));
        json!({
            "signal": "e2e load",
            "trigger_level": "Emergency",
            "action": "RejectNewWork(Normal)",
            "target": "the root region",
            "effect": "RegionAtCapacity",
            "rejected": refused,
        })
    });

    run.step("only the best-effort region is cancelled, once", || {
        // The policy names `Low` too, which the runtime leaves alone.
        let program = Program::with_policy(PolicyAction::CancelRegions(RegionPriority::Low));
        let best_effort = Occupied::open(&program, RegionPriority::BestEffort);
        let others = [RegionPriority::Low, RegionPriority::Normal]
            .map(|priority| Occupied::open(&program, priority));
        program.let_cycles_pass();
        assert_eq!(best_effort.end(), None, "cancelled without any pressure");

        program.press();
        wait_until("the best-effort region is cancelled", || {
            best_effort.end().is_some()
        });
        program.let_cycles_pass();
        program.relax();
        program.press();
        program.let_cycles_pass();
        let reason = best_effort.end().unwrap();
        assert_eq!(reason.kind(), CancelKind::ResourceUnavailable);
        for other in &others {
            assert_eq!(other.end(), None, "another region was cancelled");
        }
        assert_eq!(program.counters(), (1, 0, 0));
        assert!(program.admits_root_task(), "refused without such a policy");

        let target = format!("{:?}", best_effort.region.cx().region_id());
        best_effort.close(&program);
        for other in others {
            other.close(&program);
        }
        json!({
            "signal": "e2e load",
            "trigger_level": "Emergency",
            "action": "CancelRegions(Low)",
            "target": target,
            "effect": "ResourceUnavailable",
            "cancelled": 1,
        })
    });

    run.step(
        "the blocking pool keeps to a quarter, then grows again",
        || {
            let program = Program::with_policy(PolicyAction::ReduceLimits { factor: 0.25 });
            let pool = program.runtime.blocking_handle().unwrap();
            assert_eq!(pool.current_max_threads(), THREADS);

            program.press();
            wait_until("the pool is limited", || {
                pool.current_max_threads() == QUARTER
            });
            let jobs = Jobs::submit(&program, THREADS);
            wait_until("the first jobs run", || jobs.running() == QUARTER);
            program.let_cycles_pass();
            assert_eq!(jobs.running(), QUARTER, "more threads than the limit");

            program.relax();
            wait_until("every job has a thread", || jobs.running() == THREADS);
            assert_eq!(pool.current_max_threads(), THREADS);
            assert_eq!(program.counters(), (0, 0, 0));
            json!({
                "signal": "e2e load",
                "trigger_level": "Emergency",
                "action": "ReduceLimits(0.25)",
                "target": "the blocking pool",
                "effect": [THREADS, QUARTER, THREADS],
            })
        },
    );

    run.step("control: pressure without a policy for it", || {
        let program = Program::start();
        // Policies for a resource that nobody uses.
        let idle = || ResourceType::Custom("e2e idle".to_owned());
        program.add_policy(
            idle(),
            PolicyAction::RejectNewWork(RegionPriority::Critical),
        );
        program.add_policy(
            idle(),
            PolicyAction::CancelRegions(RegionPriority::Critical),
        );
        program.add_policy(idle(), PolicyAction::ReduceLimits { factor: 0.25 });
        let best_effort = Occupied::open(&program, RegionPriority::BestEffort);

        program.press();
        program.let_cycles_pass();
        let jobs = Jobs::submit(&program, THREADS);
        wait_until("every job has a thread", || jobs.running() == THREADS);
        for _ in 0..20 {
            assert!(program.admits_root_task(), "refused without a policy");
        }
        assert_eq!(best_effort.end(), None, "cancelled without a policy");
        assert_eq!(program.counters(), (0, 0, 0));
        assert!(program.monitor.engine().stats().triggers_fired > 0);
        best_effort.close(&program);
        json!({"signal": "e2e load", "action": "none", "effect": "none"})
    });

    run.end();
}

// ---------------------------------------------------------------------------
// E2E-OBS-03
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod under_a_memory_limit {
    use super::*;
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Command, Output, Stdio};

    const TEST: &str =
        "under_a_memory_limit::e2e_obs_03_a_policy_keeps_a_process_within_its_memory_limit";
    /// Marks the child, and says whether it installs the policy.
    const CHILD: &str = "ASUPERSYNC_PRESSURE_POLICY_E2E_CHILD";
    /// The address space that the child may use.
    const LIMIT: u64 = 3 << 30;
    /// Each request keeps this much memory until the load stops.
    const REQUEST: usize = 8 << 20;
    /// 4 GiB in all, over about ten seconds.
    const REQUESTS: usize = 512;
    const BETWEEN_REQUESTS: Duration = Duration::from_millis(20);
    const CHILD_LIMIT: Duration = Duration::from_secs(90);

    /// A size in `/proc/self/status`, in bytes.
    fn own_size(field: &str) -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let mut lines = status.lines();
        let size = lines.find_map(|line| line.strip_prefix(field)).unwrap();
        let size = size.trim_start_matches(':').trim().trim_end_matches(" kB");
        size.parse::<u64>().unwrap() * 1024
    }

    /// The child: takes requests, stops, and takes one more.
    fn serve_more_than_fits(with_policy: bool) {
        let runtime = RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .resource_sampling(CYCLE)
            .build()
            .unwrap();
        let engine = runtime.resource_monitor().engine();
        if with_policy {
            // As an application would: with the shipped thresholds for memory.
            engine.add_policy(DegradationPolicy {
                resource_type: ResourceType::Memory,
                trigger_level: DegradationLevel::Light,
                action: PolicyAction::RejectNewWork(RegionPriority::Normal),
            });
        }
        let handle = runtime.handle();
        let over = Arc::new(AtomicBool::new(false));
        let mut admitted = Vec::new();
        let mut refused = 0_u64;
        for _ in 0..REQUESTS {
            let over = Arc::clone(&over);
            let request = handle.try_spawn(async move {
                let memory = vec![1_u8; REQUEST];
                while !over.load(Ordering::SeqCst) {
                    asupersync::time::sleep(asupersync::time::wall_now(), CYCLE).await;
                }
                memory.len()
            });
            match request {
                Ok(request) => admitted.push(request),
                Err(SpawnError::RegionAtCapacity { .. }) => refused += 1,
                Err(other) => panic!("another refusal: {other}"),
            }
            std::thread::sleep(BETWEEN_REQUESTS);
        }
        let served = admitted.len();
        over.store(true, Ordering::SeqCst);
        for request in admitted {
            assert_eq!(runtime.block_on(request), REQUEST);
        }
        wait_until("a request is accepted after the load", || {
            let request = handle.try_spawn(async {});
            refused += u64::from(request.is_err());
            request.is_ok()
        });
        assert_eq!(engine.stats().requests_rejected, refused);
        let report = json!({
            "admitted": served,
            "rejected": refused,
            "peak_rss": own_size("VmHWM"),
            "vm_size": own_size("VmPeak"),
        });
        println!("CHILD_REPORT {report}");
    }

    /// Runs this test again as the child, under the limit.
    fn child(policy: &str) -> Output {
        // The shell only sets the limits: `exec` replaces it.
        let under_limits = "ulimit -c 0 && ulimit -v \"$1\" && shift && exec \"$@\"";
        let mut child = Command::new("sh")
            .args(["-c", under_limits, "sh", &(LIMIT / 1024).to_string()])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD, policy)
            // Address space that nobody uses must not take up the limit, and freed memory
            // must go back to the system.
            .env("MALLOC_ARENA_MAX", "1")
            .env("MALLOC_MMAP_THRESHOLD_", "1048576")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let began = Instant::now();
        while child.try_wait().unwrap().is_none() && began.elapsed() < CHILD_LIMIT {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = child.kill();
        child.wait_with_output().unwrap()
    }

    /// E2E-OBS-03. Before the repair the policy only counted, and the process died with it as
    /// it does without it.
    #[test]
    fn e2e_obs_03_a_policy_keeps_a_process_within_its_memory_limit() {
        if let Ok(policy) = std::env::var(CHILD) {
            return serve_more_than_fits(policy == "policy");
        }
        let mut run = Run::new("E2E-OBS-03", TEST);

        run.step("with the policy the process lives", || {
            let output = child("policy");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "{}; {}",
                output.status,
                stderr.chars().take(2000).collect::<String>()
            );
            let report = stdout
                .lines()
                // The harness of the child has printed the name of the test on this line.
                .find_map(|line| line.split_once("CHILD_REPORT "))
                .map(|(_, report)| report)
                .expect("the child reports");
            let mut report: Value = serde_json::from_str(report).unwrap();
            assert!(report["admitted"].as_u64().unwrap() > 0, "{report}");
            assert!(report["rejected"].as_u64().unwrap() > 0, "{report}");
            assert!(report["peak_rss"].as_u64().unwrap() < LIMIT, "{report}");
            report["limit_bytes"] = LIMIT.into();
            report["signal"] = "memory".into();
            report["trigger_level"] = "Light".into();
            report["action"] = "RejectNewWork(Normal)".into();
            report
        });

        run.step("control: without it the same load ends the process", || {
            let output = child("none");
            let stderr = String::from_utf8_lossy(&output.stderr);
            // An allocation that failed aborts. A panic would end with an exit code.
            assert_eq!(output.status.signal(), Some(6), "{}", output.status);
            assert!(stderr.contains("memory allocation of"), "{stderr}");
            json!({"limit_bytes": LIMIT, "action": "none", "child": output.status.to_string()})
        });

        run.end();
    }
}
