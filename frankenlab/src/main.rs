//! FrankenLab: Deterministic testing harness for async Rust.
//!
//! Record, replay, and minimize concurrency bugs with full determinism.
//! Works with any async Rust project, not just Asupersync.
//!
//! # Quick Start
//!
//! ```bash
//! frankenlab run examples/scenarios/01_race_condition.yaml
//! frankenlab explore examples/scenarios/01_race_condition.yaml --seeds 1000
//! frankenlab replay examples/scenarios/01_race_condition.yaml
//! ```

use asupersync::config::EncodingConfig;
use asupersync::lab::LabConfigSummary;
use asupersync::lab::exact_explorer::{ExactScheduleCheckpointLimits, ExactScheduleLimits};
use asupersync::lab::ldfi::HittingSetBudget;
use asupersync::lab::ldfi_trace::{
    LdfiReport, TraceLineageConfig, blind_chaos_single_fault_count, ldfi_report, support_graph_for,
};
use asupersync::lab::runtime::{
    ForcedScheduleCandidateLimits, ForcedScheduleDecodeLimits, ForcedScheduleLimits,
};
use asupersync::lab::scenario::{Scenario, ScenarioLoadLimits};
use asupersync::lab::scenario_runner::{
    ParticipantBindings, ScenarioCancellationLimits, ScenarioCancellationReport,
    ScenarioExplorationResult, ScenarioRunResult, ScenarioRunner, ScenarioRunnerError,
    ScenarioScheduleArtifact, ScenarioScheduleCheckpoint, ScenarioScheduleMinimizationReport,
    ScenarioScheduleReport,
};
use asupersync::lab::schedule_minimizer::ScheduleMinimizerLimits;
use asupersync::lab::schedule_minimizer::reproducer::{ReproducerLimits, ScheduleReproducer};
use asupersync::runtime::RuntimeBuilder;
use asupersync::trace::crashpack::ReplayCommand;
use asupersync::trace::minimizer::LogicalMinimizerClock;
use asupersync::trace::raptorq_journal_writer::{
    DurableJournalError, DurableTraceJournal, DurableTraceJournalConfig,
};
use asupersync::trace::{
    CrashPackManifest, INCIDENT_BUNDLE_SCHEMA_VERSION, IncidentBundle, IncidentCommand,
    IncidentDeterminism, IncidentEnvVar, IncidentOracleKind, IncidentPrivacy, IncidentPrivacyClass,
    IncidentProvenance, IncidentRedactionStatus, IncidentReplayMinimizationConfig,
    IncidentReplayMinimizationReport, IncidentReplayMinimizationVerdict, IncidentReplayOracle,
    IncidentReplayPackage, IncidentReplaySource, IncidentReplaySourceRole, IncidentSource,
    IncidentSourceKind, ScenarioElement, TraceMinimizer, compiled_feature_flags,
    incident_content_hash, minimize_incident_replay_package,
};
use asupersync::trace::{TraceData, TraceEvent, TraceEventKind};
use clap::{ArgAction, Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "frankenlab",
    version,
    about = "Deterministic testing harness for async Rust",
    long_about = "FrankenLab records, replays, and minimizes concurrency bugs.\n\n\
        Run deterministic test scenarios with virtual time, fault injection,\n\
        and schedule exploration. Find concurrency bugs reproducibly."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,

    /// Output as JSON instead of human-readable text
    #[arg(long, global = true, action = ArgAction::SetTrue)]
    json: bool,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run a FrankenLab scenario from a YAML file
    Run(RunArgs),

    /// Validate a scenario YAML file without executing it
    Validate(ValidateArgs),

    /// Replay a saved exact schedule, or run a scenario twice to verify determinism
    Replay(ReplayArgs),

    /// Explore seeds or exact scheduler choices to find invariant violations
    Explore(ExploreArgs),

    /// Test scenario cancellation at recorded scheduler poll boundaries
    Cancel(CancelArgs),

    /// Minimize a failing scenario's faults or execute and shrink a saved schedule
    ///
    /// Also reads the packages that `frankenlab package` writes.
    Minimize(MinimizeArgs),

    /// Write a failed scenario or a crashpack as a package for `minimize`
    Package(PackageArgs),

    /// Run the built-in time-travel demo pipeline
    Demo(DemoArgs),

    /// Recover a crash-durable RaptorQ trace journal from its surviving stripes
    TraceRecover(TraceRecoverArgs),

    /// Run lineage-driven fault injection over a recorded trace
    Ldfi(LdfiArgs),
}

#[derive(Args, Debug)]
struct RunArgs {
    /// Path to the scenario YAML file
    scenario: PathBuf,

    /// Resolve and merge includes within the scenario's directory
    ///
    /// Quote numeric, boolean and null values used as strings in resolved mode.
    #[arg(long, action = ArgAction::SetTrue)]
    resolve_includes: bool,

    /// Override the seed from the scenario file
    #[arg(long)]
    seed: Option<u64>,
}

#[derive(Args, Debug)]
struct ValidateArgs {
    /// Path to the scenario YAML file
    scenario: PathBuf,

    /// Resolve and merge includes within the scenario's directory
    ///
    /// Quote numeric, boolean and null values used as strings in resolved mode.
    #[arg(long, action = ArgAction::SetTrue)]
    resolve_includes: bool,
}

#[derive(Args, Debug)]
#[command(group(clap::ArgGroup::new("recorded_replay").args(["schedule", "reproducer"])))]
struct ReplayArgs {
    /// Path to the scenario YAML file
    scenario: PathBuf,

    /// Resolve and merge includes within the scenario's directory
    ///
    /// Quote numeric, boolean and null values used as strings in resolved mode.
    #[arg(long, action = ArgAction::SetTrue)]
    resolve_includes: bool,

    /// Force a complete schedule saved by explore --exact --schedule-out
    ///
    /// Uses the saved seed and requires the same effective scenario and code.
    #[arg(long, value_name = "FILE")]
    schedule: Option<PathBuf>,

    /// Re-execute the source and reduced choices saved by minimize --reproducer-out
    ///
    /// Both executions must reproduce the stored failure on fresh participants.
    #[arg(long, value_name = "FILE")]
    reproducer: Option<PathBuf>,

    /// Maximum task polls admitted from a saved schedule (default: 4096)
    #[arg(long, requires = "recorded_replay")]
    max_dispatches: Option<usize>,

    /// Maximum work for each forced replay execution (default: 100000)
    #[arg(long, requires = "recorded_replay")]
    max_steps: Option<u64>,

    /// Maximum encoded and decoded schedule bytes (default: 67108864)
    #[arg(long, requires = "recorded_replay", value_name = "BYTES")]
    schedule_max_bytes: Option<usize>,
}

#[derive(Args, Debug)]
struct ExploreArgs {
    /// Path to the scenario YAML file
    scenario: PathBuf,

    /// Resolve and merge includes within the scenario's directory
    ///
    /// Quote numeric, boolean and null values used as strings in resolved mode.
    #[arg(long, action = ArgAction::SetTrue)]
    resolve_includes: bool,

    /// Number of seeds to explore
    #[arg(long, default_value_t = 100, conflicts_with = "exact")]
    seeds: u64,

    /// Starting seed for exploration
    #[arg(long, default_value_t = 0, conflicts_with = "exact")]
    start_seed: u64,

    #[command(flatten)]
    exact_options: ExactExploreArgs,
}

#[derive(Args, Debug, Default)]
struct ExactExploreArgs {
    /// Explore witnessed scheduler alternatives with one worker and chaos off
    ///
    /// Timed faults and cancellation campaigns are refused in this mode.
    #[arg(long, action = ArgAction::SetTrue)]
    exact: bool,

    /// Override the fixed scenario seed used by every exact execution
    #[arg(long, requires = "exact")]
    seed: Option<u64>,

    /// Maximum fresh exact executions in this invocation (default: 100)
    #[arg(long, requires = "exact")]
    max_runs: Option<usize>,

    /// Maximum scheduler steps plus time advances per execution (default: 100000)
    #[arg(long, requires = "exact")]
    max_steps: Option<u64>,

    /// Maximum task polls per exact execution (default: 4096)
    #[arg(long, requires = "exact")]
    max_dispatches: Option<usize>,

    /// Maximum retained alternative prefixes (default: 1024)
    #[arg(long, requires = "exact")]
    max_pending_prefixes: Option<usize>,

    /// Maximum scheduler entries inspected per choice (default: 4096)
    #[arg(long, requires = "exact")]
    max_inventory_entries: Option<usize>,

    /// Continue exact exploration after a scenario failure
    #[arg(long, requires = "exact", action = ArgAction::SetTrue)]
    keep_going: bool,

    /// Resume a saved frontier for the same scenario, seed and implementation
    #[arg(long = "resume", requires = "exact", value_name = "FILE")]
    resume_checkpoint: Option<PathBuf>,

    /// Save the remaining frontier and cumulative verdict to a new file
    ///
    /// An existing file is never overwritten, including the resume input.
    #[arg(long, requires = "exact", value_name = "FILE")]
    checkpoint_out: Option<PathBuf>,

    /// Maximum encoded and decoded checkpoint bytes (default: 67108864)
    #[arg(long, requires = "exact", value_name = "BYTES")]
    checkpoint_max_bytes: Option<usize>,

    /// Save one complete execution for replay --schedule to a new file
    ///
    /// Selects the first complete failing run in this batch, otherwise the first
    /// complete run. Incomplete runs cannot be saved as replay receipts.
    #[arg(long, requires = "exact", value_name = "FILE")]
    schedule_out: Option<PathBuf>,

    /// Maximum encoded schedule output bytes (default: 67108864)
    #[arg(long, requires = "schedule_out", value_name = "BYTES")]
    schedule_max_bytes: Option<usize>,
}

#[derive(Args, Debug)]
struct CancelArgs {
    /// Path to a scenario YAML file containing a cancellation strategy
    scenario: PathBuf,

    /// Resolve and merge includes within the scenario's directory
    ///
    /// Quote numeric, boolean and null values used as strings in resolved mode.
    #[arg(long, action = ArgAction::SetTrue)]
    resolve_includes: bool,

    /// Override the seed from the scenario file
    #[arg(long)]
    seed: Option<u64>,

    /// Maximum cancellation trials, in addition to the baseline run
    #[arg(long, default_value_t = 64)]
    max_runs: usize,

    /// Maximum scheduler poll boundaries to record from the baseline
    #[arg(long = "max-polls", default_value_t = 4096)]
    max_poll_points: usize,

    /// Maximum scheduler steps for each baseline or cancellation run
    #[arg(long, default_value_t = 100_000)]
    max_steps: u64,

    /// Continue testing selected boundaries after a failed cancellation trial
    #[arg(long, action = ArgAction::SetTrue)]
    keep_going: bool,
}

#[derive(Args, Debug)]
struct MinimizeArgs {
    /// Path to a failing scenario YAML file or incident replay package JSON
    ///
    /// `frankenlab package` writes such a package.
    scenario: PathBuf,

    /// Resolve YAML scenario includes (not incident replay packages)
    ///
    /// Quote numeric, boolean and null values used as strings in resolved mode.
    #[arg(long, action = ArgAction::SetTrue)]
    resolve_includes: bool,

    /// Maximum reruns or shrink steps; 0 is unlimited only outside schedule mode
    ///
    /// The first run and the two runs that confirm a smaller scenario are extra.
    #[arg(long, default_value_t = 128)]
    max_replays: usize,

    /// Save the scenario with fewer faults to a new JSON file, which `run` reads
    #[arg(long, conflicts_with = "schedule", value_name = "FILE")]
    scenario_out: Option<PathBuf>,

    /// Per-rerun step cap; schedule mode bounds steps plus time pumps (default: 100000)
    #[arg(long = "timeout", value_name = "STEPS")]
    timeout_steps: Option<u64>,

    /// Shrink an exact saved schedule by freshly executing its retained choices
    #[arg(long, requires = "reproducer_out", value_name = "FILE")]
    schedule: Option<PathBuf>,

    /// Save a verified source-and-subsequence recipe to a new file
    #[arg(long, value_name = "FILE")]
    reproducer_out: Option<PathBuf>,

    /// Maximum source and retained dispatches in schedule mode (default: 4096)
    #[arg(long)]
    max_dispatches: Option<usize>,

    /// Maximum schedule/reproducer encoded and decoded bytes (default: 67108864)
    #[arg(long, value_name = "BYTES")]
    schedule_max_bytes: Option<usize>,

    /// Aggregate schedule replay work (default: max-replays times timeout)
    #[arg(long)]
    max_total_work: Option<u64>,

    /// Fresh matching runs for each accepted schedule candidate (default: 2)
    #[arg(long)]
    confirmations: Option<usize>,
}

impl MinimizeArgs {
    /// Refuses the options of schedule mode when there is no schedule.
    fn refuse_schedule_options(&self) -> Result<(), String> {
        let given = self.reproducer_out.is_some()
            || self.max_dispatches.is_some()
            || self.schedule_max_bytes.is_some()
            || self.max_total_work.is_some()
            || self.confirmations.is_some();
        if given {
            return Err(
                "--reproducer-out, --max-dispatches, --schedule-max-bytes, --max-total-work and \
                 --confirmations need --schedule or a package with a saved schedule"
                    .to_string(),
            );
        }
        Ok(())
    }

    fn schedule_work(&self) -> u64 {
        self.timeout_steps.unwrap_or(100_000)
    }

    fn schedule_decode_limits(&self) -> Result<ForcedScheduleDecodeLimits, String> {
        let bytes = schedule_byte_limit(self.schedule_max_bytes)?;
        let dispatches = self.max_dispatches.unwrap_or(4096);
        Ok(ForcedScheduleDecodeLimits::new(bytes, dispatches, bytes))
    }
}

#[derive(Args, Debug)]
struct PackageArgs {
    /// Failing scenario YAML file, or the crashpack JSON of a lab test
    ///
    /// A crashpack does not hold its program: `minimize` keeps it as evidence
    /// and prints its command, but cannot replay it.
    input: PathBuf,

    /// Folder for package.json and copies of its sources
    ///
    /// Files that are already there are never overwritten.
    #[arg(long, value_name = "DIR")]
    out: PathBuf,

    /// Seed of the failing run (default: the seed in the scenario)
    #[arg(long, conflicts_with = "schedule")]
    seed: Option<u64>,

    /// Saved schedule of the failing run, from `explore --exact --schedule-out`
    #[arg(long, value_name = "FILE")]
    schedule: Option<PathBuf>,

    /// Resolve scenario includes and store the composed scenario
    #[arg(long, action = ArgAction::SetTrue)]
    resolve_includes: bool,
}

#[derive(Args, Debug)]
struct DemoArgs {
    /// Which demo stage to run
    #[command(subcommand)]
    stage: Option<DemoStage>,
}

#[derive(Subcommand, Debug)]
enum DemoStage {
    /// Run the full demo pipeline (default)
    All,
    /// Run only scenario validation
    Validate,
    /// Run scenario and show results
    Run,
    /// Explore seeds to find failures
    Explore,
}

#[derive(Args, Debug)]
struct TraceRecoverArgs {
    /// Directory holding the durable RaptorQ trace journal (stripe + manifest +
    /// params files written by `DurableTraceJournal::record_epoch`)
    journal_dir: PathBuf,

    /// Recover this specific epoch instead of the latest recoverable one
    #[arg(long)]
    epoch: Option<u64>,

    /// Number of stripe files (failure domains) each epoch was spread across;
    /// must match the journal's writer configuration
    #[arg(long, default_value_t = 3)]
    stripe_count: usize,

    /// Write the recovered checkpoint bytes to this file (otherwise only a
    /// recovery summary is reported)
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct LdfiArgs {
    /// Path to a JSON file holding the recorded trace (a serialized `Vec<TraceEvent>`)
    trace: PathBuf,

    /// `stable_name` of the trace event kind that produces the target invariant
    /// outcome (the "oracle"), e.g. `user_trace`, `obligation_commit`, `down_delivered`
    #[arg(long, default_value = "user_trace")]
    outcome_kind: String,

    /// For `user_trace` outcomes, only treat events whose message contains this
    /// substring as the outcome
    #[arg(long)]
    outcome_contains: Option<String>,

    /// Maximum fault depth k to enumerate
    #[arg(long, default_value_t = 3)]
    depth: usize,

    /// Maximum number of minimal fault hypotheses to return
    #[arg(long, default_value_t = 64)]
    max_hypotheses: usize,
}

// ---------------------------------------------------------------------------
// Scenario loading
// ---------------------------------------------------------------------------

const REPLAY_DIVERGENCE_PREFIX: &str = "[ASUP-E401]";

fn parse_scenario(path: &Path, yaml: &str) -> Result<asupersync::lab::scenario::Scenario, String> {
    serde_yaml::from_str(yaml).map_err(|e| {
        format!(
            "Failed to parse {}: {e}. Hint: check indentation and field names",
            path.display()
        )
    })
}

fn load_scenario(path: &Path, resolve_includes: bool) -> Result<Scenario, String> {
    if resolve_includes {
        return Scenario::load_resolved(path, ScenarioLoadLimits::default())
            .map_err(|error| error.to_string());
    }
    let yaml =
        fs::read_to_string(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    parse_scenario(path, &yaml)
}

fn runner_error_message(err: ScenarioRunnerError) -> String {
    match err {
        ScenarioRunnerError::Validation {
            scenario_id,
            errors,
        } => {
            let detail: Vec<String> = errors.iter().map(|e| format!("  - {e}")).collect();
            format!(
                "Scenario validation failed for '{scenario_id}':\n{}",
                detail.join("\n")
            )
        }
        ScenarioRunnerError::UnknownOracle(name) => {
            format!(
                "Unknown oracle '{name}'. Available: {}",
                asupersync::lab::meta::mutation::ALL_ORACLE_INVARIANTS.join(", ")
            )
        }
        ScenarioRunnerError::ReplayDivergence {
            seed,
            first,
            second,
        } => {
            format!(
                "{REPLAY_DIVERGENCE_PREFIX} Replay divergence at seed {seed}: \
                run1(event_hash={}, steps={}) != run2(event_hash={}, steps={})",
                first.event_hash, first.steps, second.event_hash, second.steps,
            )
        }
    }
}

fn pretty_json_or<T: serde::Serialize>(value: &T, fallback: &'static str) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| fallback.to_string())
}

fn scenario_with_fault_indices(scenario: &Scenario, fault_indices: &[usize]) -> Scenario {
    let mut reduced = scenario.clone();
    reduced.faults = fault_indices
        .iter()
        .filter_map(|&index| scenario.faults.get(index).cloned())
        .collect();
    reduced
}

fn apply_per_replay_step_cap(scenario: &mut Scenario, per_replay_step_cap: Option<u64>) {
    if let Some(cap) = per_replay_step_cap {
        scenario.lab.max_steps = Some(
            scenario
                .lab
                .max_steps
                .map_or(cap, |existing| existing.min(cap)),
        );
    }
}

// ---------------------------------------------------------------------------
// Failure signatures
// ---------------------------------------------------------------------------

/// Fresh runs that must show the original failure before it counts as verified.
const CONFIRMATIONS: usize = 2;

/// One fresh run. The signature of a run that passed is empty.
#[derive(Debug, Clone, Default)]
struct Replay {
    signature: Vec<String>,
    seed: u64,
    schedule_hash: u64,
    trace_fingerprint: u64,
}

/// A run's result in the form that the key `expect` of a scenario's `metadata`
/// takes.
fn signature_text(signature: &[String]) -> String {
    if signature.is_empty() {
        "pass".to_string()
    } else {
        format!("fail:{}", signature.join(" | "))
    }
}

fn run_signature(scenario: &Scenario, result: &ScenarioRunResult) -> Vec<String> {
    ScenarioRunner::failure_signature(scenario, &result.lab_report, &result.oracle_report)
}

fn replay_scenario(scenario: &Scenario) -> Result<Replay, String> {
    let result = ScenarioRunner::run(scenario).map_err(runner_error_message)?;
    Ok(Replay {
        signature: run_signature(scenario, &result),
        seed: result.seed,
        schedule_hash: result.certificate.schedule_hash,
        trace_fingerprint: result.certificate.trace_fingerprint,
    })
}

fn replay_schedule(
    scenario: &Scenario,
    artifact: &ScenarioScheduleArtifact,
    max_dispatches: usize,
    max_work: u64,
) -> Result<Replay, String> {
    let limits = ForcedScheduleLimits::new(max_dispatches, max_work);
    let report = ScenarioRunner::replay_schedule_artifact(scenario, artifact, limits)
        .map_err(|error| error.to_string())?;
    Ok(Replay {
        signature: ScenarioRunner::failure_signature(scenario, &report.lab, &report.oracle_report),
        seed: artifact.schedule().seed(),
        schedule_hash: report.execution.schedule_hash,
        trace_fingerprint: report.lab.trace_fingerprint,
    })
}

/// Refuses a run that passed, or that failed otherwise than recorded.
fn require_failure(found: &[String], recorded: Option<&[String]>) -> Result<(), String> {
    match recorded {
        Some(recorded) if recorded != found => Err(format!(
            "the recorded result is {}, but the replay gives {}",
            signature_text(recorded),
            signature_text(found)
        )),
        _ if found.is_empty() => {
            Err("scenario does not currently fail; minimization needs a failing input".to_string())
        }
        _ => Ok(()),
    }
}

/// Refuses an existing output before any work is done for it.
fn require_new_output(path: &Path) -> Result<(), String> {
    match path.try_exists() {
        Ok(false) => Ok(()),
        Ok(true) => Err(format!(
            "Output {} already exists; choose a new path",
            path.display()
        )),
        Err(error) => Err(format!("Cannot inspect output {}: {error}", path.display())),
    }
}

/// Never overwrites, also not a file that appeared after the early check.
fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()))
        .map_err(|error| format!("Cannot write {}: {error}", path.display()))
}

// ---------------------------------------------------------------------------
// Run
// ---------------------------------------------------------------------------

fn format_run_result(
    result: &ScenarioRunResult,
    bindings: &ParticipantBindings,
    json: bool,
) -> String {
    if json {
        pretty_json_or(&result.to_json_with_bindings(bindings), "{}")
    } else {
        let status = if result.passed() { "PASS" } else { "FAIL" };
        let steps = result.lab_report.steps_total;
        // A zero-step run executed nothing, so its oracles observed nothing.
        let empty_run = if steps == 0 { " (no workload ran)" } else { "" };
        let mut lines = vec![
            format!("Scenario: {} [{}]", result.scenario_id, status),
            format!("Seed: {}", result.seed),
            format!("Steps: {steps}{empty_run}"),
        ];
        lines.extend(bindings.summary_line());
        lines.push(format!("Faults injected: {}", result.faults_injected));
        lines.push(format!(
            "Oracles: {}/{} passed ({} not fed by the lab runtime)",
            result.oracle_report.passed_count,
            result.oracle_report.checked.len(),
            result.oracle_report.unfed_count()
        ));
        if !result.lab_report.invariant_violations.is_empty() {
            lines.push(format!(
                "Invariant violations: {}",
                result.lab_report.invariant_violations.join(", ")
            ));
        }
        lines.push(format!(
            "Certificate: event_hash={}, schedule_hash={}",
            result.certificate.event_hash, result.certificate.schedule_hash
        ));
        lines.join("\n")
    }
}

/// The shell command that repeats a run, with the seed that it used.
fn repeat_command(args: &RunArgs, seed: u64) -> String {
    let file = args.scenario.display().to_string().replace('\'', r"'\''");
    let includes = if args.resolve_includes {
        " --resolve-includes"
    } else {
        ""
    };
    format!("frankenlab run '{file}'{includes} --seed {seed}")
}

#[allow(clippy::needless_pass_by_value)]
fn cmd_run(args: RunArgs, json: bool) -> Result<(), String> {
    let scenario = load_scenario(&args.scenario, args.resolve_includes)?;
    let mut result =
        ScenarioRunner::run_with_seed(&scenario, args.seed).map_err(runner_error_message)?;
    let bindings = ScenarioRunner::participant_bindings(&scenario);
    // The library knows neither the file nor this program.
    let repeat = repeat_command(&args, result.seed);
    result.replay_metadata.repro_command = Some(repeat.clone());

    let output = format_run_result(&result, &bindings, json);
    println!("{output}");
    if !json && !result.passed() {
        println!(
            "Failure: {}",
            signature_text(&run_signature(&scenario, &result))
        );
        println!("Repeat: {repeat}");
    }

    if result.passed() {
        Ok(())
    } else {
        Err("Scenario assertions failed".to_string())
    }
}

// ---------------------------------------------------------------------------
// Validate
// ---------------------------------------------------------------------------

#[allow(clippy::needless_pass_by_value)]
fn cmd_validate(args: ValidateArgs, json: bool) -> Result<(), String> {
    let scenario = load_scenario(&args.scenario, args.resolve_includes)?;
    let errors = scenario.validate();

    if json {
        let report = serde_json::json!({
            "scenario": args.scenario.display().to_string(),
            "scenario_id": scenario.id,
            "valid": errors.is_empty(),
            "errors": errors.iter().map(ToString::to_string).collect::<Vec<_>>(),
        });
        println!("{}", pretty_json_or(&report, ""));
    } else if errors.is_empty() {
        println!("Scenario '{}' is valid", scenario.id);
    } else {
        let mut lines = vec![format!("Scenario '{}' has errors:", scenario.id)];
        for err in &errors {
            lines.push(format!("  - {err}"));
        }
        println!("{}", lines.join("\n"));
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err("Scenario validation failed".to_string())
    }
}

// ---------------------------------------------------------------------------
// Replay
// ---------------------------------------------------------------------------

#[allow(clippy::needless_pass_by_value)]
fn cmd_replay(args: ReplayArgs, json: bool) -> Result<(), String> {
    let scenario = load_scenario(&args.scenario, args.resolve_includes)?;
    if let Some(path) = &args.reproducer {
        let byte_limit = schedule_byte_limit(args.schedule_max_bytes)?;
        let max_dispatches = args.max_dispatches.unwrap_or(4096);
        let reproducer = read_schedule_reproducer(
            path,
            schedule_reproducer_limits(byte_limit, max_dispatches),
        )?;
        let report = ScenarioRunner::replay_schedule_reproducer(
            &scenario,
            &reproducer,
            ForcedScheduleCandidateLimits::new(
                max_dispatches,
                max_dispatches,
                args.max_steps.unwrap_or(100_000),
            ),
        )
        .map_err(|error| error.to_string())?;
        if json {
            let mut output = report.to_json();
            output["scenario"] = serde_json::json!(args.scenario.display().to_string());
            output["scenario_id"] = serde_json::json!(scenario.id);
            output["seed"] = serde_json::json!(reproducer.source().seed());
            println!("{}", pretty_json_or(&output, "{}"));
        } else {
            println!(
                "Minimized schedule replay: {} [FAIL] (seed={}, source dispatches={}, retained={})",
                scenario.id,
                reproducer.source().seed(),
                reproducer.source().dispatches().len(),
                report.execution.consumed_source_indices.len(),
            );
            println!("Source and candidate both reproduced the original failure");
            for violation in &report.execution.lab.invariant_violations {
                println!("  Invariant: {violation}");
            }
            for entry in report.oracle_report.entries.iter().filter(|entry| !entry.passed) {
                println!(
                    "  Oracle {}: {}",
                    entry.invariant,
                    entry.violation.as_deref().unwrap_or("failed"),
                );
            }
        }
        return Err("Minimized schedule replay reproduced a scenario failure".to_string());
    }
    if let Some(path) = &args.schedule {
        let byte_limit = schedule_byte_limit(args.schedule_max_bytes)?;
        let max_dispatches = args.max_dispatches.unwrap_or(4096);
        let artifact = read_schedule_artifact(
            path,
            ForcedScheduleDecodeLimits::new(byte_limit, max_dispatches, byte_limit),
        )?;
        let report = ScenarioRunner::replay_schedule_artifact(
            &scenario,
            &artifact,
            ForcedScheduleLimits::new(max_dispatches, args.max_steps.unwrap_or(100_000)),
        )
        .map_err(|error| error.to_string())?;
        if json {
            let mut output = report.to_json();
            output["scenario"] = serde_json::json!(args.scenario.display().to_string());
            output["scenario_id"] = serde_json::json!(scenario.id);
            output["seed"] = serde_json::json!(artifact.schedule().seed());
            println!("{}", pretty_json_or(&output, "{}"));
        } else {
            let status = if report.passed() { "PASS" } else { "FAIL" };
            println!(
                "Exact schedule replay: {} [{status}] (seed={}, dispatches={}, schedule_hash={})",
                scenario.id,
                artifact.schedule().seed(),
                report.execution.dispatches,
                report.execution.schedule_hash,
            );
            for violation in &report.lab.invariant_violations {
                println!("  Invariant: {violation}");
            }
            for entry in report
                .oracle_report
                .entries
                .iter()
                .filter(|entry| !entry.passed)
            {
                println!(
                    "  Oracle {}: {}",
                    entry.invariant,
                    entry.violation.as_deref().unwrap_or("failed"),
                );
            }
        }
        return if report.passed() {
            Ok(())
        } else {
            Err("Exact schedule replay reproduced a scenario failure".to_string())
        };
    }
    let result = ScenarioRunner::validate_replay(&scenario).map_err(runner_error_message)?;
    println!("{}", format_replay_result(&args.scenario, &result, json));

    Ok(())
}

fn format_replay_result(scenario: &Path, result: &ScenarioRunResult, json: bool) -> String {
    if json {
        let report = serde_json::json!({
            "scenario": scenario.display().to_string(),
            "scenario_id": result.scenario_id,
            "deterministic": true,
            "passed": result.passed(),
            "seed": result.seed,
            "event_hash": result.certificate.event_hash,
            "schedule_hash": result.certificate.schedule_hash,
            "trace_fingerprint": result.certificate.trace_fingerprint,
            "fingerprint_basis": result.lab_report.fingerprint_basis(),
            "steps": result.certificate.steps,
        });
        pretty_json_or(&report, "")
    } else {
        // Two runs without a step always agree, which proves nothing.
        let empty_run = if result.certificate.steps == 0 {
            " (no workload ran)"
        } else {
            ""
        };
        // The two runs agree. What they agree on can be a failure.
        let failed = if result.passed() {
            ""
        } else {
            "\nThe scenario fails in both runs"
        };
        format!(
            "Replay verified: {} (seed={}, event_hash={}, schedule_hash={}){empty_run}{failed}",
            result.scenario_id,
            result.seed,
            result.certificate.event_hash,
            result.certificate.schedule_hash
        )
    }
}

// ---------------------------------------------------------------------------
// Explore
// ---------------------------------------------------------------------------

#[allow(clippy::cast_possible_truncation)]
fn format_explore_result(result: &ScenarioExplorationResult, json: bool) -> String {
    if json {
        pretty_json_or(&result.to_json(), "{}")
    } else {
        let status = if result.all_passed() && result.seeds_explored > 0 {
            "PASS"
        } else {
            "FAIL"
        };
        let mut lines = vec![
            format!("Exploration: {} [{}]", result.scenario_id, status),
            format!("Seeds: {}/{} passed", result.passed, result.seeds_explored),
            format!("Unique fingerprints: {}", result.unique_fingerprints),
            result.distinct_schedules_line(),
        ];
        if let Some(seed) = result.first_failure_seed {
            lines.push(format!("First failure at seed: {seed}"));
        }
        lines.join("\n")
    }
}

#[allow(clippy::cast_possible_truncation, clippy::needless_pass_by_value)]
fn cmd_explore(args: ExploreArgs, json: bool) -> Result<(), String> {
    let scenario = load_scenario(&args.scenario, args.resolve_includes)?;
    if args.exact_options.exact {
        return cmd_explore_exact(&scenario, &args.exact_options, json);
    }
    let result = ScenarioRunner::explore_seeds(&scenario, args.start_seed, args.seeds as usize)
        .map_err(runner_error_message)?;

    let output = format_explore_result(&result, json);
    println!("{output}");

    if result.seeds_explored == 0 {
        Err("No seed was explored: --seeds must be at least 1".to_string())
    } else if result.all_passed() {
        Ok(())
    } else {
        Err(format!(
            "{} of {} seeds failed",
            result.failed, result.seeds_explored
        ))
    }
}

impl ExactExploreArgs {
    fn limits(&self) -> ExactScheduleLimits {
        ExactScheduleLimits::new(
            self.max_runs.unwrap_or(100),
            self.max_steps.unwrap_or(100_000),
            self.max_dispatches.unwrap_or(4096),
            self.max_pending_prefixes.unwrap_or(1024),
            self.max_inventory_entries.unwrap_or(4096),
        )
    }

    fn checkpoint_limits(&self) -> Result<ExactScheduleCheckpointLimits, String> {
        let bytes = self.checkpoint_max_bytes.unwrap_or(64 * 1024 * 1024);
        if bytes == 0 {
            return Err("--checkpoint-max-bytes must be positive".to_string());
        }
        // The codec checks encoded and decoded storage before allocating.
        // Aggregate element bounds also fit inside the caller's byte budget;
        // they are intentionally independent of one execution's poll bound.
        Ok(ExactScheduleCheckpointLimits {
            max_encoded_bytes: bytes,
            max_decoded_bytes: bytes,
            max_prefixes: self.limits().max_pending_prefixes,
            max_decisions: bytes,
            max_dispatches: bytes,
        })
    }
}

fn schedule_byte_limit(value: Option<usize>) -> Result<usize, String> {
    let bytes = value.unwrap_or(64 * 1024 * 1024);
    if bytes == 0 {
        return Err("--schedule-max-bytes must be positive".to_string());
    }
    Ok(bytes)
}

fn read_schedule_artifact(
    path: &Path,
    limits: ForcedScheduleDecodeLimits,
) -> Result<ScenarioScheduleArtifact, String> {
    let bytes = read_schedule_bytes(path, limits.max_encoded_bytes)?;
    ScenarioScheduleArtifact::from_canonical_bytes(&bytes, limits)
        .map_err(|error| format!("Invalid schedule {}: {error}", path.display()))
}

fn read_schedule_bytes(path: &Path, max_encoded_bytes: usize) -> Result<Vec<u8>, String> {
    if !fs::metadata(path)
        .map_err(|error| format!("Cannot inspect schedule {}: {error}", path.display()))?
        .is_file()
    {
        return Err(format!("Schedule {} must be a regular file", path.display()));
    }
    let file = fs::File::open(path)
        .map_err(|error| format!("Cannot open schedule {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("Cannot inspect schedule {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("Schedule {} must be a regular file", path.display()));
    }
    let byte_limit = u64::try_from(max_encoded_bytes)
        .map_err(|_| "Schedule byte limit is not representable".to_string())?;
    let read_limit = byte_limit
        .checked_add(1)
        .ok_or_else(|| "Schedule byte limit is too large".to_string())?;
    if metadata.len() > byte_limit {
        return Err(format!("Schedule {} exceeds its byte limit", path.display()));
    }
    let mut bytes = Vec::new();
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("Cannot read schedule {}: {error}", path.display()))?;
    if bytes.len() > max_encoded_bytes {
        return Err(format!("Schedule {} exceeds its byte limit", path.display()));
    }
    Ok(bytes)
}

fn schedule_reproducer_limits(bytes: usize, dispatches: usize) -> ReproducerLimits {
    ReproducerLimits {
        max_encoded_bytes: bytes,
        max_source_dispatches: dispatches,
        max_retained_dispatches: dispatches,
        max_decoded_dispatch_bytes: bytes,
    }
}

fn read_schedule_reproducer(
    path: &Path,
    limits: ReproducerLimits,
) -> Result<ScheduleReproducer, String> {
    let bytes = read_schedule_bytes(path, limits.max_encoded_bytes)?;
    ScheduleReproducer::try_from_canonical_bytes(&bytes, limits)
        .map_err(|error| format!("Invalid schedule reproducer {}: {error}", path.display()))
}

fn write_schedule_reproducer(
    path: &Path,
    reproducer: &ScheduleReproducer,
    byte_limit: usize,
) -> Result<(), String> {
    let bytes = reproducer
        .to_canonical_bytes(byte_limit)
        .map_err(|error| format!("Cannot encode schedule reproducer: {error}"))?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| {
            format!(
                "Cannot create reproducer {}: {error}. Choose a new output path",
                path.display()
            )
        })?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("Cannot finish reproducer {}: {error}", path.display()))
}

fn write_schedule_artifact(
    path: &Path,
    artifact: &ScenarioScheduleArtifact,
    byte_limit: usize,
) -> Result<(), String> {
    let bytes = artifact
        .to_canonical_bytes()
        .map_err(|error| format!("Cannot encode schedule: {error}"))?;
    if bytes.len() > byte_limit {
        return Err(format!("Schedule {} exceeds its byte limit", path.display()));
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| {
            format!(
                "Cannot create schedule {}: {error}. Choose a new output path",
                path.display()
            )
        })?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("Cannot finish schedule {}: {error}", path.display()))
}

fn read_schedule_checkpoint(
    path: &Path,
    limits: ExactScheduleCheckpointLimits,
) -> Result<ScenarioScheduleCheckpoint, String> {
    if !fs::metadata(path)
        .map_err(|error| format!("Cannot inspect checkpoint {}: {error}", path.display()))?
        .is_file()
    {
        return Err(format!(
            "Checkpoint {} must be a regular file",
            path.display()
        ));
    }
    let file = fs::File::open(path)
        .map_err(|error| format!("Cannot open checkpoint {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("Cannot inspect checkpoint {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "Checkpoint {} must be a regular file",
            path.display()
        ));
    }
    let byte_limit = u64::try_from(limits.max_encoded_bytes)
        .map_err(|_| "Checkpoint byte limit is not representable".to_string())?;
    let read_limit = byte_limit
        .checked_add(1)
        .ok_or_else(|| "Checkpoint byte limit is too large".to_string())?;
    if metadata.len() > byte_limit {
        return Err(format!(
            "Checkpoint {} exceeds its byte limit",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("Cannot read checkpoint {}: {error}", path.display()))?;
    if bytes.len() > limits.max_encoded_bytes {
        return Err(format!(
            "Checkpoint {} exceeds its byte limit",
            path.display()
        ));
    }
    ScenarioScheduleCheckpoint::from_canonical_bytes(&bytes, limits)
        .map_err(|error| format!("Invalid checkpoint {}: {error}", path.display()))
}

fn write_schedule_checkpoint(
    path: &Path,
    checkpoint: &ScenarioScheduleCheckpoint,
    limits: ExactScheduleCheckpointLimits,
) -> Result<(), String> {
    let bytes = checkpoint
        .to_canonical_bytes(limits)
        .map_err(|error| format!("Cannot encode checkpoint: {error}"))?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| {
            format!(
                "Cannot create checkpoint {}: {error}. Choose a new output path",
                path.display()
            )
        })?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("Cannot finish checkpoint {}: {error}", path.display()))
}

fn format_schedule_result(report: &ScenarioScheduleReport, json: bool) -> String {
    if json {
        return pretty_json_or(&report.to_json(), "{}");
    }
    let status = if report.passed() {
        "PASS"
    } else {
        "INCOMPLETE OR FAILED"
    };
    let mut lines = vec![
        format!(
            "Exact schedule exploration: {} [{status}]",
            report.scenario_id
        ),
        format!("Seed: {}", report.seed),
        format!("Termination: {:?}", report.termination),
        format!("Fresh executions: {}", report.runs.len()),
        format!("Cumulative executions: {}", report.progress.runs),
        format!("Pending prefixes: {}", report.pending_prefixes),
        format!("Omitted alternatives: {}", report.progress.omitted),
        format!("Scenario failures: {}", report.scenario_failed),
    ];
    for (index, run) in report
        .runs
        .iter()
        .enumerate()
        .filter(|(_, run)| !run.passed())
    {
        lines.push(format!(
            "Execution {}: {:?} ({} steps)",
            index + 1,
            run.execution.termination,
            run.execution.lab.steps_total
        ));
        lines.extend(
            run.execution
                .lab
                .invariant_violations
                .iter()
                .map(|violation| format!("  Invariant: {violation}")),
        );
        lines.extend(
            run.oracle_report
                .entries
                .iter()
                .filter(|entry| !entry.passed)
                .map(|entry| {
                    format!(
                        "  Oracle {}: {}",
                        entry.invariant,
                        entry.violation.as_deref().unwrap_or("failed")
                    )
                }),
        );
    }
    if !report.historical_progress_verified {
        lines.push(
            "Checkpoint history is unverified; this invocation verifies only fresh executions"
                .to_string(),
        );
    }
    lines.push(
        "Coverage: schedule-tree exploration for this admitted model, including equivalent schedules"
            .to_string(),
    );
    lines.join("\n")
}

fn schedule_command_result(report: &ScenarioScheduleReport) -> Result<(), String> {
    if report.passed() {
        return Ok(());
    }
    if report.scenario_failed > 0 {
        return Err(format!(
            "Exact exploration recorded {} scenario failures",
            report.scenario_failed
        ));
    }
    if !report.historical_progress_verified {
        return Err(
            "Checkpoint history remains unverified; fresh execution results are in the report"
                .to_string(),
        );
    }
    Err(format!(
        "Exact exploration is incomplete: {:?} ({} prefixes remain, {} alternatives omitted)",
        report.termination, report.pending_prefixes, report.progress.omitted
    ))
}

fn cmd_explore_exact(
    scenario: &Scenario,
    args: &ExactExploreArgs,
    json: bool,
) -> Result<(), String> {
    let checkpoint_limits = args.checkpoint_limits()?;
    let schedule_bytes = schedule_byte_limit(args.schedule_max_bytes)?;
    if let Some(path) = &args.schedule_out {
        if args.checkpoint_out.as_ref() == Some(path) {
            return Err("Schedule and checkpoint outputs require different paths".to_string());
        }
        if path.try_exists().map_err(|error| {
            format!("Cannot inspect schedule output {}: {error}", path.display())
        })? {
            return Err(format!(
                "Schedule output {} already exists; choose a new output path",
                path.display()
            ));
        }
    }
    if let Some(path) = &args.checkpoint_out
        && path.try_exists().map_err(|error| {
            format!(
                "Cannot inspect checkpoint output {}: {error}",
                path.display()
            )
        })?
    {
        return Err(format!(
            "Checkpoint output {} already exists; choose a new output path",
            path.display()
        ));
    }
    let mut checkpoint = if let Some(path) = &args.resume_checkpoint {
        read_schedule_checkpoint(path, checkpoint_limits)?
    } else {
        ScenarioRunner::new_schedule_checkpoint(scenario, args.seed, args.limits())
            .map_err(|error| error.to_string())?
    };
    let report = ScenarioRunner::resume_schedules(
        scenario,
        args.seed,
        args.limits(),
        &mut checkpoint,
        !args.keep_going,
    )
    .map_err(|error| error.to_string())?;
    println!("{}", format_schedule_result(&report, json));
    if let Some(path) = &args.checkpoint_out {
        write_schedule_checkpoint(path, &checkpoint, checkpoint_limits)?;
        if !json {
            println!("Checkpoint: {}", path.display());
        }
    }
    if let Some(path) = &args.schedule_out {
        let selected = report
            .runs
            .iter()
            .enumerate()
            .find(|(_, run)| run.execution.schedule.is_some() && !run.passed())
            .or_else(|| {
                report
                    .runs
                    .iter()
                    .enumerate()
                    .find(|(_, run)| run.execution.schedule.is_some())
            })
            .ok_or_else(|| {
                "No complete schedule receipt in this batch; no replay artifact was written"
                    .to_string()
            })?;
        let artifact = selected
            .1
            .replay_artifact()
            .map_err(|error| error.to_string())?;
        write_schedule_artifact(path, &artifact, schedule_bytes)?;
        if !json {
            println!("Schedule: {} (execution {})", path.display(), selected.0 + 1);
        }
    }
    schedule_command_result(&report)
}

// ---------------------------------------------------------------------------
// Cancellation campaigns
// ---------------------------------------------------------------------------

fn append_cancellation_failures(lines: &mut Vec<String>, run: &ScenarioRunResult) {
    lines.extend(
        run.lab_report
            .invariant_violations
            .iter()
            .map(|violation| format!("  Invariant: {violation}")),
    );
    lines.extend(
        run.oracle_report
            .entries
            .iter()
            .filter(|entry| !entry.passed)
            .map(|entry| {
                format!(
                    "  Oracle {}: {}",
                    entry.invariant,
                    entry.violation.as_deref().unwrap_or("failed")
                )
            }),
    );
}

fn format_cancel_result(report: &ScenarioCancellationReport, json: bool) -> String {
    if json {
        return pretty_json_or(&report.to_json(), "{}");
    }
    let status = if report.passed() { "PASS" } else { "FAIL" };
    let baseline_status = if report.baseline.passed() {
        "PASS"
    } else {
        "FAIL"
    };
    let recorded = report.baseline_schedule.as_ref().map_or_else(
        || "unavailable".to_string(),
        |schedule| schedule.dispatches().len().to_string(),
    );
    let passed_trials = report.trials.iter().filter(|trial| trial.passed()).count();
    let mut lines = vec![
        format!(
            "Cancellation campaign: {} [{status}]",
            report.baseline.scenario_id
        ),
        format!("Seed: {}", report.baseline.seed),
        format!("Termination: {}", report.termination.as_str()),
        format!(
            "Baseline: {baseline_status}; quiescent={}",
            report.baseline.lab_report.quiescent
        ),
        format!("Recorded scheduler poll boundaries: {recorded}"),
        format!("Selected trials: {}", report.selected_polls.len()),
        format!("Executed trials: {}", report.trials.len()),
        format!("Trials passed: {passed_trials}/{}", report.trials.len()),
        format!(
            "Untested selected boundaries: {}",
            report.remaining_trials()
        ),
    ];
    if !report.baseline.passed() {
        append_cancellation_failures(&mut lines, &report.baseline);
    }
    for trial in report.trials.iter().filter(|trial| !trial.passed()) {
        lines.push(format!(
            "  Poll {}: {:?}; target terminal={}, quiescent={}",
            trial.poll_index,
            trial.injection,
            trial.target_terminal,
            trial.run.lab_report.quiescent
        ));
        append_cancellation_failures(&mut lines, &trial.run);
    }
    lines.join("\n")
}

fn cancellation_command_result(report: &ScenarioCancellationReport) -> Result<(), String> {
    if report.passed() {
        Ok(())
    } else {
        Err(format!(
            "Cancellation campaign did not pass: {} ({} selected boundaries untested)",
            report.termination.as_str(),
            report.remaining_trials()
        ))
    }
}

#[allow(clippy::needless_pass_by_value)]
fn cmd_cancel(args: CancelArgs, json: bool) -> Result<(), String> {
    let scenario = load_scenario(&args.scenario, args.resolve_includes)?;
    let limits = ScenarioCancellationLimits {
        max_runs: args.max_runs,
        max_poll_points: args.max_poll_points,
        max_steps_per_run: args.max_steps,
        stop_on_failure: !args.keep_going,
    };
    let report = ScenarioRunner::run_cancellation_campaign(&scenario, args.seed, limits)
        .map_err(|error| format!("Cancellation campaign: {error}"))?;
    println!("{}", format_cancel_result(&report, json));
    cancellation_command_result(&report)
}

// ---------------------------------------------------------------------------
// Minimize
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct FaultMinimizeOutcome {
    original_fault_count: usize,
    minimized_fault_count: usize,
    removed_fault_count: usize,
    minimized_fault_indices: Vec<usize>,
    removed_fault_indices: Vec<usize>,
    reduction_ratio: f64,
    replay_attempts: usize,
    budget_exhausted: bool,
    verified_still_failing: bool,
    /// Fresh runs of the result that gave the failure of the original.
    confirmations: usize,
    failure_signature: Vec<String>,
    seed: u64,
    schedule_hash: u64,
    candidates: Vec<CandidateReplay>,
}

/// One smaller fault list that was run.
#[derive(Debug, Clone, Serialize)]
struct CandidateReplay {
    fault_indices: Vec<usize>,
    same_failure: bool,
}

#[derive(Debug, Clone, Serialize)]
struct MinimizeScenarioReport {
    schema_version: u32,
    input_kind: &'static str,
    minimized_surface: &'static str,
    scenario: String,
    scenario_id: String,
    per_replay_step_cap: Option<u64>,
    outcome: FaultMinimizeOutcome,
    minimized_scenario: Scenario,
    #[serde(skip_serializing_if = "Option::is_none")]
    saved_to: Option<String>,
}

#[derive(Debug, Clone)]
enum MinimizeInput {
    ScenarioYaml(Box<Scenario>),
    IncidentReplayPackageJson(Box<FailurePackage>),
}

/// An incident replay package and the one key that frankenlab adds to it.
/// Readers of the plain package ignore that key.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FailurePackage {
    #[serde(flatten)]
    package: IncidentReplayPackage,
    /// The recorded failure, as [`ScenarioRunner::failure_signature`] names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure_signature: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum PackageResult {
    /// The recorded failure was replayed, and the smaller one confirmed.
    VerifiedStillFailing,
    /// A source ran, but the recorded failure was not confirmed.
    NotReproduced,
    /// The package holds nothing that the lab can run.
    EvidenceRetainedNotExecuted,
}

impl PackageResult {
    const fn text(self) -> &'static str {
        match self {
            Self::VerifiedStillFailing => "verified still failing",
            Self::NotReproduced => "not reproduced",
            Self::EvidenceRetainedNotExecuted => "evidence retained, not executed",
        }
    }
}

/// What the replays of a package made smaller.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "minimized_surface", rename_all = "snake_case")]
enum PackageReplay {
    Faults(FaultMinimizeOutcome),
    Schedule(serde_json::Value),
}

/// What became of one source of a package.
#[derive(Debug, Clone, Serialize)]
struct PackageSourceUse {
    source_id: String,
    found: String,
}

#[derive(Debug, Clone, Serialize)]
struct MinimizeIncidentReplayPackageReport {
    schema_version: u32,
    input_kind: &'static str,
    minimized_surface: &'static str,
    package: String,
    package_id: String,
    result: PackageResult,
    detail: Option<String>,
    recorded_failure_signature: Option<Vec<String>>,
    replay: Option<PackageReplay>,
    minimized_scenario: Option<Scenario>,
    #[serde(skip_serializing_if = "Option::is_none")]
    saved_to: Option<String>,
    sources: Vec<PackageSourceUse>,
    /// Recorded features that this binary was built without.
    missing_feature_flags: Vec<String>,
    /// The recorded command. It is never run.
    command: String,
    per_replay_step_cap: Option<u64>,
    oracle: IncidentReplayOracle,
    config: IncidentReplayMinimizationConfig,
    verification: IncidentReplayPackageVerification,
    outcome: IncidentReplayMinimizationReport,
}

#[derive(Debug, Clone, Serialize)]
struct IncidentReplayPackageVerification {
    #[serde(flatten)]
    status: IncidentReplayPackageVerificationStatus,
    #[serde(flatten)]
    required_evidence: IncidentReplayPackageRequiredEvidence,
    retained_source_count: usize,
    retained_feature_flag_count: usize,
    budget_exhausted: bool,
}

#[derive(Debug, Clone, Serialize)]
struct IncidentReplayPackageVerificationStatus {
    emitted_repro: bool,
    verified_still_failing: bool,
    oracle_stable: bool,
}

#[derive(Debug, Clone, Serialize)]
struct IncidentReplayPackageRequiredEvidence {
    required_source_roles_present: bool,
    required_trace_fingerprint_present: bool,
}

fn parse_minimize_input(path: &Path, raw: &str) -> Result<MinimizeInput, String> {
    if let Ok(package) = serde_json::from_str::<FailurePackage>(raw) {
        return Ok(MinimizeInput::IncidentReplayPackageJson(Box::new(package)));
    }

    parse_scenario(path, raw).map(|scenario| MinimizeInput::ScenarioYaml(Box::new(scenario)))
}

fn load_minimize_input(path: &Path, resolve_includes: bool) -> Result<MinimizeInput, String> {
    if resolve_includes {
        // Expand once, before the minimizer starts evaluating candidates. The
        // returned scenario and emitted minimum contain no include directives.
        return load_scenario(path, true)
            .map(|scenario| MinimizeInput::ScenarioYaml(Box::new(scenario)));
    }
    let raw =
        fs::read_to_string(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    parse_minimize_input(path, &raw)
}

fn fault_elements(fault_count: usize) -> Vec<ScenarioElement> {
    (0..fault_count)
        .map(|index| ScenarioElement::AdvanceTime {
            nanos: u64::try_from(index).expect("fault index fits in u64") + 1,
        })
        .collect()
}

fn fault_indices_from_elements(elements: &[ScenarioElement]) -> Vec<usize> {
    let mut indices: Vec<usize> = elements
        .iter()
        .filter_map(|element| match element {
            ScenarioElement::AdvanceTime { nanos } => nanos
                .checked_sub(1)
                .and_then(|index| usize::try_from(index).ok()),
            _ => None,
        })
        .collect();
    indices.sort_unstable();
    indices.dedup();
    indices
}

/// Finds a smaller fault list that fails exactly like the full one.
///
/// The full list runs twice first and must give the same failure both times,
/// and the recorded one if there is a record. A smaller list counts only if its
/// run gives the same signature: not another failure, and not one of two. The
/// smallest one is run [`CONFIRMATIONS`] times more.
fn minimize_fault_indices(
    fault_count: usize,
    max_replays: usize,
    recorded: Option<&[String]>,
    replay: impl FnMut(&[usize]) -> Result<Replay, String>,
) -> Result<FaultMinimizeOutcome, String> {
    let replay = RefCell::new(replay);
    let replay_attempts = Cell::new(0usize);
    let run = |indices: &[usize]| {
        replay_attempts.set(replay_attempts.get() + 1);
        (replay.borrow_mut())(indices)
    };

    let all: Vec<usize> = (0..fault_count).collect();
    let original = run(&all)?;
    require_failure(&original.signature, recorded)?;
    let mut confirmed = run(&all)?;
    if confirmed.signature != original.signature {
        return Err(format!(
            "the failure is not stable: the first replay gives {}, the second {}",
            signature_text(&original.signature),
            signature_text(&confirmed.signature)
        ));
    }

    // The second run of the full list is the first one of the budget.
    let candidates = RefCell::new(Vec::new());
    let budget_exhausted = Cell::new(false);
    let same_failure = |elements: &[ScenarioElement]| {
        let fault_indices = fault_indices_from_elements(elements);
        if fault_indices.len() == fault_count {
            return true;
        }
        // The search can come back to a list.
        let known = candidates
            .borrow()
            .iter()
            .find(|candidate: &&CandidateReplay| candidate.fault_indices == fault_indices)
            .map(|candidate| candidate.same_failure);
        if let Some(same_failure) = known {
            return same_failure;
        }
        if max_replays != 0 && candidates.borrow().len() + 1 >= max_replays {
            budget_exhausted.set(true);
            return false;
        }
        let same_failure =
            run(&fault_indices).is_ok_and(|found| found.signature == original.signature);
        candidates.borrow_mut().push(CandidateReplay {
            fault_indices,
            same_failure,
        });
        same_failure
    };
    // The search itself always keeps one fault.
    let (minimized_fault_indices, reduction_ratio) = if same_failure(&[]) {
        (Vec::new(), if fault_count == 0 { 0.0 } else { 1.0 })
    } else {
        let report = TraceMinimizer::minimize_with_clock(
            &fault_elements(fault_count),
            same_failure,
            &LogicalMinimizerClock::new(),
        );
        (
            fault_indices_from_elements(&report.minimized_elements()),
            report.reduction_ratio,
        )
    };

    let removed_fault_indices: Vec<usize> = all
        .into_iter()
        .filter(|index| !minimized_fault_indices.contains(index))
        .collect();
    if !removed_fault_indices.is_empty() {
        for _ in 0..CONFIRMATIONS {
            confirmed = run(&minimized_fault_indices)?;
            if confirmed.signature != original.signature {
                return Err(format!(
                    "the smaller scenario is not confirmed: it gives {}, the original {}",
                    signature_text(&confirmed.signature),
                    signature_text(&original.signature)
                ));
            }
        }
    }

    Ok(FaultMinimizeOutcome {
        original_fault_count: fault_count,
        minimized_fault_count: minimized_fault_indices.len(),
        removed_fault_count: removed_fault_indices.len(),
        minimized_fault_indices,
        removed_fault_indices,
        reduction_ratio,
        replay_attempts: replay_attempts.get(),
        budget_exhausted: budget_exhausted.get(),
        verified_still_failing: true,
        confirmations: CONFIRMATIONS,
        failure_signature: original.signature,
        seed: confirmed.seed,
        schedule_hash: confirmed.schedule_hash,
        candidates: candidates.into_inner(),
    })
}

fn minimize_scenario_report(
    scenario_path: &Path,
    scenario: &Scenario,
    recorded: Option<&[String]>,
    max_replays: usize,
    per_replay_step_cap: Option<u64>,
    mut replay: impl FnMut(&Scenario) -> Result<Replay, String>,
) -> Result<MinimizeScenarioReport, String> {
    let reduce = |indices: &[usize]| {
        let mut reduced = scenario_with_fault_indices(scenario, indices);
        apply_per_replay_step_cap(&mut reduced, per_replay_step_cap);
        reduced
    };
    let outcome =
        minimize_fault_indices(scenario.faults.len(), max_replays, recorded, |indices| {
            replay(&reduce(indices))
        })?;

    Ok(MinimizeScenarioReport {
        schema_version: 1,
        input_kind: "scenario_yaml",
        minimized_surface: "faults",
        scenario: scenario_path.display().to_string(),
        scenario_id: scenario.id.clone(),
        per_replay_step_cap,
        minimized_scenario: reduce(&outcome.minimized_fault_indices),
        outcome,
        saved_to: None,
    })
}

fn fault_outcome_lines(outcome: &FaultMinimizeOutcome) -> Vec<String> {
    vec![
        format!(
            "Minimized faults: {} -> {} ({:.1}% reduction)",
            outcome.original_fault_count,
            outcome.minimized_fault_count,
            outcome.reduction_ratio * 100.0
        ),
        format!("Kept fault indices: {:?}", outcome.minimized_fault_indices),
        format!("Removed fault indices: {:?}", outcome.removed_fault_indices),
        format!(
            "Replay attempts: {}{}",
            outcome.replay_attempts,
            if outcome.budget_exhausted {
                " (budget exhausted)"
            } else {
                ""
            }
        ),
        format!("Failure: {}", signature_text(&outcome.failure_signature)),
        format!(
            "Seed: {}, schedule hash: {}",
            outcome.seed, outcome.schedule_hash
        ),
    ]
}

/// Writes the smaller scenario where `--scenario-out` says.
fn save_scenario(args: &MinimizeArgs, scenario: &Scenario) -> Result<Option<String>, String> {
    let Some(path) = &args.scenario_out else {
        return Ok(None);
    };
    let json = scenario
        .to_json()
        .map_err(|error| format!("Cannot encode the scenario: {error}"))?;
    write_new_file(path, json.as_bytes())?;
    Ok(Some(path.display().to_string()))
}

fn incident_replay_step_budget(max_replays: usize) -> usize {
    if max_replays == 0 {
        usize::MAX
    } else {
        max_replays
    }
}

/// What the lab can run of a package.
#[derive(Default)]
struct PackageSources {
    scenario: Option<Scenario>,
    schedule: Option<ScenarioScheduleArtifact>,
    replayed_roles: Vec<IncidentReplaySourceRole>,
    uses: Vec<PackageSourceUse>,
}

impl PackageSources {
    /// Reads the sources beside the package. A source that is missing, changed
    /// or of another kind is kept as evidence, with the reason.
    fn load(args: &MinimizeArgs, package: &IncidentReplayPackage) -> Result<Self, String> {
        let limits = args.schedule_decode_limits()?;
        let folder = args.scenario.parent().unwrap_or_else(|| Path::new(""));
        let mut sources = Self::default();
        for source in &package.sources {
            let found = match read_package_source(folder, source) {
                Ok(bytes) => sources.take(source.role, &bytes, limits),
                Err(reason) => reason,
            };
            sources.uses.push(PackageSourceUse {
                source_id: source.source_id.clone(),
                found,
            });
        }
        Ok(sources)
    }

    fn take(
        &mut self,
        role: IncidentReplaySourceRole,
        bytes: &[u8],
        limits: ForcedScheduleDecodeLimits,
    ) -> String {
        let no_schedule = match ScenarioScheduleArtifact::from_canonical_bytes(bytes, limits) {
            Ok(_) if self.schedule.is_some() => return "a second schedule, not used".to_string(),
            Ok(schedule) => {
                self.schedule = Some(schedule);
                self.replayed_roles.push(role);
                return "saved schedule".to_string();
            }
            Err(error) => error,
        };
        let scenario = std::str::from_utf8(bytes)
            .ok()
            .and_then(|text| serde_yaml::from_str::<Scenario>(text).ok())
            .filter(|scenario| scenario.validate().is_empty());
        match scenario {
            None => format!("no valid scenario, and no saved schedule: {no_schedule}"),
            Some(_) if self.scenario.is_some() => "a second scenario, not used".to_string(),
            Some(scenario) => {
                self.scenario = Some(scenario);
                self.replayed_roles.push(role);
                "scenario".to_string()
            }
        }
    }
}

fn read_package_source(folder: &Path, source: &IncidentReplaySource) -> Result<Vec<u8>, String> {
    const MAX_BYTES: u64 = 64 * 1024 * 1024;

    let path = source.artifact_path.as_deref().ok_or("no file recorded")?;
    if !Path::new(path)
        .components()
        .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
    {
        return Err("path leaves the folder of the package".to_string());
    }
    let path = folder.join(path);
    let metadata = fs::metadata(&path).map_err(|error| format!("file not read: {error}"))?;
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return Err("not a regular file of at most 64 MiB".to_string());
    }
    let bytes = fs::read(&path).map_err(|error| format!("file not read: {error}"))?;
    if incident_content_hash(&bytes) != source.content_hash {
        return Err("content differs from content_hash".to_string());
    }
    Ok(bytes)
}

/// A package's failure after it was replayed, made smaller and confirmed.
struct ConfirmedFailure {
    signature: Vec<String>,
    replay: PackageReplay,
    minimized_scenario: Option<Scenario>,
    reproducer: Option<ScheduleReproducer>,
}

/// Without a record, the failure of the first replay counts as the original.
fn minimize_package_failure(
    args: &MinimizeArgs,
    scenario: &Scenario,
    schedule: Option<&ScenarioScheduleArtifact>,
    recorded: Option<&[String]>,
) -> Result<ConfirmedFailure, String> {
    let Some(schedule) = schedule else {
        let report = minimize_scenario_report(
            &args.scenario,
            scenario,
            recorded,
            args.max_replays,
            args.timeout_steps,
            replay_scenario,
        )?;
        return Ok(ConfirmedFailure {
            signature: report.outcome.failure_signature.clone(),
            replay: PackageReplay::Faults(report.outcome),
            minimized_scenario: Some(report.minimized_scenario),
            reproducer: None,
        });
    };
    let limits = args.schedule_decode_limits()?;
    let original = replay_schedule(
        scenario,
        schedule,
        limits.max_dispatches,
        args.schedule_work(),
    )?;
    require_failure(&original.signature, recorded)?;
    let (report, last) = shrink_schedule(args, scenario, schedule)?;
    Ok(ConfirmedFailure {
        replay: PackageReplay::Schedule(schedule_minimize_json(&report, &last)),
        signature: last.signature,
        minimized_scenario: None,
        reproducer: Some(report.reproducer),
    })
}

/// The class of a failure. One without a class of its own is a protocol error.
fn incident_oracle_kind(signature: &[String]) -> IncidentOracleKind {
    let named = |part: &str| signature.iter().any(|name| name.contains(part));
    if named("panic") {
        IncidentOracleKind::Panic
    } else if named("obligation") {
        IncidentOracleKind::ObligationLeak
    } else if named("cancellation") {
        IncidentOracleKind::CancellationLeak
    } else if named("quiescen") || named("task") {
        IncidentOracleKind::QuiescenceViolation
    } else {
        IncidentOracleKind::ProtocolError
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one sequence: load the sources, confirm the failure, shrink the package, report"
)]
fn minimize_incident_replay_package_report(
    args: &MinimizeArgs,
    failure: &FailurePackage,
) -> Result<
    (
        MinimizeIncidentReplayPackageReport,
        Option<ScheduleReproducer>,
    ),
    String,
> {
    let package = &failure.package;
    let recorded = failure.failure_signature.as_deref();
    let PackageSources {
        scenario,
        schedule,
        replayed_roles,
        uses,
    } = PackageSources::load(args, package)?;
    if schedule.is_none() {
        args.refuse_schedule_options()?;
    } else if args.scenario_out.is_some() {
        return Err(
            "--scenario-out has no effect on a package with a saved schedule; use --reproducer-out"
                .to_string(),
        );
    }

    let confirmed = match (scenario, &schedule) {
        (Some(mut scenario), schedule) => {
            if let Some(seed) = package.determinism.seed {
                scenario.lab.seed = seed;
            }
            minimize_package_failure(args, &scenario, schedule.as_ref(), recorded)
                .map_err(|reason| (PackageResult::NotReproduced, reason))
        }
        (None, Some(_)) => Err((
            PackageResult::EvidenceRetainedNotExecuted,
            "the package holds a saved schedule, but not its scenario".to_string(),
        )),
        (None, None) => Err((
            PackageResult::EvidenceRetainedNotExecuted,
            "the package holds no scenario that the lab can run".to_string(),
        )),
    };
    let (result, detail, confirmed) = match confirmed {
        Ok(confirmed) => (
            PackageResult::VerifiedStillFailing,
            recorded.is_none().then(|| {
                "the package records no failure; the first replay's counts as the original"
                    .to_string()
            }),
            Some(confirmed),
        ),
        Err((result, reason)) => (result, Some(reason), None),
    };

    let signature = confirmed
        .as_ref()
        .map_or(&[][..], |found| found.signature.as_slice());
    let oracle = IncidentReplayOracle {
        kind: incident_oracle_kind(signature),
        expected_signal: confirmed.as_ref().map_or_else(
            || "no confirmed replay".to_string(),
            |found| signature_text(&found.signature),
        ),
        // Only a failure that fresh runs have confirmed may justify a removal.
        stable: confirmed.is_some(),
        required_source_roles: if confirmed.is_some() {
            replayed_roles
        } else {
            Vec::new()
        },
        required_trace_fingerprint: None,
    };
    let config = IncidentReplayMinimizationConfig {
        step_budget: incident_replay_step_budget(args.max_replays),
        // A replay runs with the features of this binary, so it cannot show
        // that a recorded one is not needed.
        shrink_feature_flags: false,
    };
    let outcome = minimize_incident_replay_package(package, oracle.clone(), config);
    let mut verification = verify_incident_replay_package_repro(&oracle, &outcome);
    let (replay, minimized_scenario, reproducer) = match confirmed {
        Some(found) => (
            Some(found.replay),
            found.minimized_scenario,
            found.reproducer,
        ),
        None => (None, None, None),
    };
    if let Some(PackageReplay::Faults(faults)) = &replay {
        verification.budget_exhausted |= faults.budget_exhausted;
    }
    let compiled = compiled_feature_flags();

    let report = MinimizeIncidentReplayPackageReport {
        schema_version: 1,
        input_kind: "incident_replay_package_json",
        minimized_surface: "replay_package_sources",
        package: args.scenario.display().to_string(),
        package_id: package.package_id.clone(),
        result,
        detail,
        recorded_failure_signature: failure.failure_signature.clone(),
        replay,
        minimized_scenario,
        saved_to: None,
        sources: uses,
        missing_feature_flags: package
            .determinism
            .feature_flags
            .iter()
            .filter(|flag| !compiled.contains(&flag.as_str()))
            .cloned()
            .collect(),
        command: command_text(&package.command),
        per_replay_step_cap: args.timeout_steps,
        oracle,
        config,
        verification,
        outcome,
    };
    Ok((report, reproducer))
}

/// A command as one line for a shell. It comes from a file, so a word with
/// anything special in it is quoted, and control characters show as escapes.
fn command_text(command: &IncidentCommand) -> String {
    let word = |text: &str| {
        let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:=,+@%".contains(c);
        if !text.is_empty() && text.chars().all(plain) {
            return text.to_string();
        }
        let mut shown = String::from("'");
        for c in text.chars() {
            if c.is_control() {
                shown.extend(c.escape_default());
            } else if c == '\'' {
                shown.push_str(r"'\''");
            } else {
                shown.push(c);
            }
        }
        shown.push('\'');
        shown
    };
    let env = command
        .env
        .iter()
        .map(|var| format!("{}={}", word(&var.key), word(&var.value)));
    let args = std::iter::once(&command.program).chain(&command.args);
    env.chain(args.map(|arg| word(arg)))
        .collect::<Vec<_>>()
        .join(" ")
}

fn verify_incident_replay_package_repro(
    oracle: &IncidentReplayOracle,
    outcome: &IncidentReplayMinimizationReport,
) -> IncidentReplayPackageVerification {
    let Some(repro) = &outcome.repro else {
        return IncidentReplayPackageVerification {
            status: IncidentReplayPackageVerificationStatus {
                emitted_repro: false,
                verified_still_failing: false,
                oracle_stable: oracle.stable,
            },
            required_evidence: IncidentReplayPackageRequiredEvidence {
                required_source_roles_present: false,
                required_trace_fingerprint_present: false,
            },
            retained_source_count: 0,
            retained_feature_flag_count: 0,
            budget_exhausted: outcome.contains_issue(
                asupersync::trace::IncidentReplayMinimizationIssueKind::BudgetExhausted,
            ),
        };
    };

    let required_source_roles_present = oracle.required_source_roles.iter().all(|role| {
        repro
            .retained_sources
            .iter()
            .any(|source| source.role == *role)
    });
    let required_trace_fingerprint_present =
        oracle
            .required_trace_fingerprint
            .as_ref()
            .is_none_or(|required| {
                repro
                    .retained_sources
                    .iter()
                    .any(|source| source.trace_fingerprint.as_ref() == Some(required))
            });
    let verified_still_failing =
        oracle.stable && required_source_roles_present && required_trace_fingerprint_present;

    IncidentReplayPackageVerification {
        status: IncidentReplayPackageVerificationStatus {
            emitted_repro: true,
            verified_still_failing,
            oracle_stable: oracle.stable,
        },
        required_evidence: IncidentReplayPackageRequiredEvidence {
            required_source_roles_present,
            required_trace_fingerprint_present,
        },
        retained_source_count: repro.retained_sources.len(),
        retained_feature_flag_count: repro.retained_feature_flags.len(),
        budget_exhausted: repro.summary.budget_exhausted,
    }
}

fn incident_verdict_tag(verdict: IncidentReplayMinimizationVerdict) -> &'static str {
    match verdict {
        IncidentReplayMinimizationVerdict::Minimized => "minimized",
        IncidentReplayMinimizationVerdict::AlreadyMinimal => "already_minimal",
        IncidentReplayMinimizationVerdict::BudgetExhausted => "budget_exhausted",
        IncidentReplayMinimizationVerdict::Inconclusive => "inconclusive",
        IncidentReplayMinimizationVerdict::Blocked => "blocked",
    }
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

#[expect(
    clippy::too_many_lines,
    reason = "the lines of one report, in the order in which they are printed"
)]
fn format_incident_minimize_result(report: &MinimizeIncidentReplayPackageReport) -> String {
    let verdict = incident_verdict_tag(report.outcome.verdict);
    let mut lines = vec![
        format!(
            "Incident replay package: {} [{}]",
            report.package_id, verdict
        ),
        format!(
            "Result: {}{}",
            report.result.text(),
            report
                .detail
                .as_ref()
                .map_or_else(String::new, |detail| format!(" ({detail})"))
        ),
        format!("Shrink steps: {}", report.outcome.steps.len()),
        format!(
            "Emitted repro: {}",
            yes_no(report.verification.status.emitted_repro)
        ),
        format!(
            "Verified still failing: {}",
            yes_no(report.verification.status.verified_still_failing)
        ),
        format!(
            "Oracle stable: {}",
            yes_no(report.verification.status.oracle_stable)
        ),
        format!(
            "Required source roles present: {}",
            yes_no(
                report
                    .verification
                    .required_evidence
                    .required_source_roles_present,
            )
        ),
        format!(
            "Required trace fingerprint present: {}",
            yes_no(
                report
                    .verification
                    .required_evidence
                    .required_trace_fingerprint_present,
            )
        ),
        format!(
            "Retained source count: {}",
            report.verification.retained_source_count
        ),
        format!(
            "Retained feature flag count: {}",
            report.verification.retained_feature_flag_count
        ),
        format!(
            "Budget exhausted: {}",
            yes_no(report.verification.budget_exhausted)
        ),
    ];

    if let Some(cap) = report.per_replay_step_cap {
        lines.push(format!("Per-rerun step cap: {cap}"));
    }

    if let Some(repro) = &report.outcome.repro {
        lines.push(format!(
            "Replay units: {} -> {}",
            repro.summary.original_units, repro.summary.minimized_units
        ));
        lines.push(format!(
            "Retained sources: {}",
            repro.retained_sources.len()
        ));
        lines.push(format!("Removed sources: {:?}", repro.removed_source_ids));
        lines.push(format!(
            "Removed feature flags: {:?}",
            repro.removed_feature_flags
        ));
    } else {
        lines.push(format!("Issues: {}", report.outcome.issues.len()));
        for issue in &report.outcome.issues {
            lines.push(format!("  - {}: {}", issue.field, issue.message));
        }
    }

    match &report.replay {
        Some(PackageReplay::Faults(faults)) => lines.extend(fault_outcome_lines(faults)),
        Some(PackageReplay::Schedule(schedule)) => lines.push(format!(
            "Minimized schedule: {} -> {} dispatches, {}",
            schedule["original_dispatches"],
            schedule["retained_dispatches"],
            report.oracle.expected_signal
        )),
        None => {}
    }
    for source in &report.sources {
        lines.push(format!(
            "Source {}: {}",
            source.source_id.escape_debug(),
            source.found
        ));
    }
    if !report.missing_feature_flags.is_empty() {
        lines.push(format!(
            "Recorded features that this binary lacks: {}",
            report.missing_feature_flags.join(", ")
        ));
    }
    if let Some(path) = &report.saved_to {
        lines.push(format!("Saved to: {path}"));
    }
    lines.push(format!("Recorded command (not run): {}", report.command));

    lines.join("\n")
}

#[allow(clippy::needless_pass_by_value)]
fn cmd_minimize(args: MinimizeArgs, json: bool) -> Result<(), String> {
    for output in [&args.scenario_out, &args.reproducer_out]
        .into_iter()
        .flatten()
    {
        require_new_output(output)?;
    }
    if let Some(path) = &args.schedule {
        let scenario = load_scenario(&args.scenario, args.resolve_includes)?;
        return cmd_minimize_schedule(&args, json, &scenario, path);
    }
    let input = load_minimize_input(&args.scenario, args.resolve_includes)?;
    match input {
        MinimizeInput::ScenarioYaml(scenario) => {
            args.refuse_schedule_options()?;
            cmd_minimize_scenario(&args, json, &scenario)
        }
        MinimizeInput::IncidentReplayPackageJson(package) => {
            cmd_minimize_incident_replay_package(&args, json, &package)
        }
    }
}

/// Shrinks a saved schedule and then replays the recipe it saved: signature
/// and schedule hash are those of that last run.
fn shrink_schedule(
    args: &MinimizeArgs,
    scenario: &Scenario,
    artifact: &ScenarioScheduleArtifact,
) -> Result<(ScenarioScheduleMinimizationReport, Replay), String> {
    let limits = args.schedule_decode_limits()?;
    let dispatches = limits.max_dispatches;
    let max_work = args.schedule_work();
    let max_total_work = match args.max_total_work {
        Some(work) => work,
        None => u64::try_from(args.max_replays)
            .ok()
            .and_then(|attempts| attempts.checked_mul(max_work))
            .ok_or_else(|| "Schedule minimization work budget overflow".to_string())?,
    };
    let report = ScenarioRunner::minimize_schedule_artifact(
        scenario,
        artifact,
        ScheduleMinimizerLimits {
            max_source_dispatches: dispatches,
            max_attempts: args.max_replays,
            max_work_per_attempt: max_work,
            max_total_work,
            confirmations: args.confirmations.unwrap_or(CONFIRMATIONS),
        },
        schedule_reproducer_limits(limits.max_encoded_bytes, dispatches),
    )
    .map_err(|error| error.to_string())?;
    let last = ScenarioRunner::replay_schedule_reproducer(
        scenario,
        &report.reproducer,
        ForcedScheduleCandidateLimits::new(dispatches, dispatches, max_work),
    )
    .map_err(|error| error.to_string())?;
    let lab = &last.execution.lab;
    let replay = Replay {
        signature: ScenarioRunner::failure_signature(scenario, lab, &last.oracle_report),
        seed: artifact.schedule().seed(),
        schedule_hash: lab.trace_certificate.schedule_hash,
        trace_fingerprint: lab.trace_fingerprint,
    };
    Ok((report, replay))
}

fn schedule_minimize_json(
    report: &ScenarioScheduleMinimizationReport,
    last: &Replay,
) -> serde_json::Value {
    let mut result = report.to_json();
    result["seed"] = serde_json::json!(last.seed);
    result["schedule_hash"] = serde_json::json!(last.schedule_hash);
    result["failure_signature"] = serde_json::json!(last.signature);
    result
}

fn cmd_minimize_schedule(
    args: &MinimizeArgs,
    json: bool,
    scenario: &Scenario,
    source: &Path,
) -> Result<(), String> {
    let output = args
        .reproducer_out
        .as_ref()
        .ok_or_else(|| "--schedule requires --reproducer-out".to_string())?;
    let limits = args.schedule_decode_limits()?;
    let artifact = read_schedule_artifact(source, limits)?;
    let (report, last) = shrink_schedule(args, scenario, &artifact)?;
    // Only a freshly confirmed result reaches this write. create_new also
    // protects against an output appearing after the early path check.
    write_schedule_reproducer(output, &report.reproducer, limits.max_encoded_bytes)?;
    if json {
        let mut result = schedule_minimize_json(&report, &last);
        result["scenario"] = serde_json::json!(args.scenario.display().to_string());
        result["scenario_id"] = serde_json::json!(scenario.id);
        result["schedule"] = serde_json::json!(source.display().to_string());
        result["reproducer"] = serde_json::json!(output.display().to_string());
        println!("{}", pretty_json_or(&result, "{}"));
    } else {
        println!(
            "Minimized schedule: {} -> {} dispatches",
            artifact.schedule().dispatches().len(),
            report.minimized.retained_source_indices().len(),
        );
        println!("Stop: {:?}", report.minimized.stop());
        println!(
            "Fresh executions: {} ({} charged work units)",
            report.minimized.stats().attempts,
            report.minimized.stats().charged_work,
        );
        println!("Failure: {}", signature_text(&last.signature));
        println!("Seed: {}, schedule hash: {}", last.seed, last.schedule_hash);
        println!(
            "Verified still failing: yes ({} fresh candidate confirmations)",
            report.minimized.confirmations(),
        );
        println!("Reproducer: {}", output.display());
    }
    Ok(())
}

fn cmd_minimize_scenario(
    args: &MinimizeArgs,
    json: bool,
    scenario: &Scenario,
) -> Result<(), String> {
    let mut report = minimize_scenario_report(
        &args.scenario,
        scenario,
        None,
        args.max_replays,
        args.timeout_steps,
        replay_scenario,
    )?;
    report.saved_to = save_scenario(args, &report.minimized_scenario)?;

    if json {
        println!("{}", pretty_json_or(&report, "{}"));
    } else {
        for line in fault_outcome_lines(&report.outcome) {
            println!("{line}");
        }
        if let Some(cap) = report.per_replay_step_cap {
            println!("Per-rerun step cap: {cap}");
        }
        println!(
            "Verified still failing: yes ({} fresh runs gave this failure)",
            report.outcome.confirmations
        );
        if let Some(path) = &report.saved_to {
            println!("Saved to: {path}");
        }
    }

    Ok(())
}

fn cmd_minimize_incident_replay_package(
    args: &MinimizeArgs,
    json: bool,
    package: &FailurePackage,
) -> Result<(), String> {
    let (mut report, reproducer) = minimize_incident_replay_package_report(args, package)?;
    if let Some(scenario) = &report.minimized_scenario {
        report.saved_to = save_scenario(args, scenario)?;
    }
    if let (Some(path), Some(reproducer)) = (&args.reproducer_out, &reproducer) {
        let bytes = args.schedule_decode_limits()?.max_encoded_bytes;
        write_schedule_reproducer(path, reproducer, bytes)?;
        report.saved_to = Some(path.display().to_string());
    }

    if json {
        println!("{}", pretty_json_or(&report, "{}"));
    } else {
        println!("{}", format_incident_minimize_result(&report));
    }

    if report.result == PackageResult::VerifiedStillFailing {
        Ok(())
    } else {
        Err(format!(
            "Package {}: {}",
            report.result.text(),
            report.detail.unwrap_or_default()
        ))
    }
}

// ---------------------------------------------------------------------------
// Package
// ---------------------------------------------------------------------------

/// What a package needs of a crashpack. The library type can only be written.
#[derive(Debug, Deserialize)]
struct CrashPackFile {
    manifest: CrashPackManifest,
    #[serde(default)]
    replay: Option<ReplayCommand>,
}

/// One file that goes beside `package.json`, and is a source of the package.
struct PackageFile {
    name: &'static str,
    kind: IncidentSourceKind,
    payload: Vec<u8>,
    trace_fingerprint: u64,
}

fn package_command(program: &str, args: &[&str]) -> IncidentCommand {
    IncidentCommand {
        program: program.to_string(),
        args: args.iter().map(ToString::to_string).collect(),
        env: Vec::new(),
        working_dir: ".".to_string(),
    }
}

/// The triple that this binary was built for, as far as `cfg!` tells.
fn target_triple() -> String {
    let arch = std::env::consts::ARCH;
    let env = if cfg!(target_env = "msvc") {
        "msvc"
    } else if cfg!(target_env = "musl") {
        "musl"
    } else {
        "gnu"
    };
    match std::env::consts::OS {
        "linux" => format!("{arch}-unknown-linux-{env}"),
        "macos" => format!("{arch}-apple-darwin"),
        "windows" => format!("{arch}-pc-windows-{env}"),
        os => format!("{arch}-unknown-{os}"),
    }
}

fn package_config_hash(config_hash: u64) -> String {
    incident_content_hash(format!("lab-config:{config_hash:016x}").as_bytes())
}

/// Builds the package through the incident importer, which checks paths,
/// hashes, sizes and secret-like text.
fn new_package(
    id: &str,
    files: &[PackageFile],
    command: IncidentCommand,
    determinism: IncidentDeterminism,
    captured_commit: Option<String>,
) -> Result<IncidentReplayPackage, String> {
    let source = |file: &PackageFile| IncidentSource {
        source_id: file.name.to_string(),
        kind: file.kind.clone(),
        artifact_path: Some(file.name.to_string()),
        content_hash: incident_content_hash(&file.payload),
        content_bytes: u64::try_from(file.payload.len()).unwrap_or(u64::MAX),
        redaction_status: IncidentRedactionStatus::NotRequired,
        payload_snippet: None,
        metadata: BTreeMap::from([(
            "trace_fingerprint".to_string(),
            serde_json::json!(format!("{:016x}", file.trace_fingerprint)),
        )]),
    };
    let report = IncidentBundle {
        schema_version: INCIDENT_BUNDLE_SCHEMA_VERSION,
        bundle_id: id.to_string(),
        sources: files.iter().map(source).collect(),
        command,
        determinism,
        privacy: IncidentPrivacy {
            classification: IncidentPrivacyClass::Internal,
            redaction_status: IncidentRedactionStatus::NotRequired,
            redaction_policy_id: "none".to_string(),
        },
        provenance: IncidentProvenance {
            capture_id: id.to_string(),
            origin: "frankenlab package".to_string(),
            reporter: format!("frankenlab {}", env!("CARGO_PKG_VERSION")),
            captured_commit,
            related_bead_id: None,
        },
        metadata: BTreeMap::new(),
    }
    .import_replay_package();
    report.package.ok_or_else(|| {
        let reasons: Vec<_> = report
            .blocked_reasons
            .iter()
            .map(|reason| format!("  - {}: {}", reason.field, reason.message))
            .collect();
        format!("The package was refused:\n{}", reasons.join("\n"))
    })
}

/// Runs the scenario, or replays its saved schedule, and records the failure.
fn scenario_package(
    args: &PackageArgs,
    raw: Vec<u8>,
) -> Result<(FailurePackage, Vec<PackageFile>), String> {
    let (mut scenario, name, payload) = if args.resolve_includes {
        let scenario = load_scenario(&args.input, true)?;
        let json = scenario
            .to_json()
            .map_err(|error| format!("Cannot encode the composed scenario: {error}"))?;
        (scenario, "scenario.json", json.into_bytes())
    } else {
        let yaml = std::str::from_utf8(&raw)
            .map_err(|error| format!("Failed to read {}: {error}", args.input.display()))?;
        (parse_scenario(&args.input, yaml)?, "scenario.yaml", raw)
    };
    let schedule = match &args.schedule {
        Some(path) => {
            let bytes = read_schedule_bytes(path, schedule_byte_limit(None)?)?;
            let limits = ForcedScheduleDecodeLimits::new(bytes.len(), usize::MAX, usize::MAX);
            let artifact = ScenarioScheduleArtifact::from_canonical_bytes(&bytes, limits)
                .map_err(|error| format!("Invalid schedule {}: {error}", path.display()))?;
            Some((bytes, artifact))
        }
        None => None,
    };
    let seed = schedule
        .as_ref()
        .map(|(_, artifact)| artifact.schedule().seed())
        .or(args.seed);
    scenario.lab.seed = seed.unwrap_or(scenario.lab.seed);

    let failure = match &schedule {
        Some((_, artifact)) => replay_schedule(&scenario, artifact, usize::MAX, 100_000)?,
        None => replay_scenario(&scenario)?,
    };
    if failure.signature.is_empty() {
        return Err(format!(
            "Scenario {} passes at seed {}; a package needs a run that fails",
            scenario.id, failure.seed
        ));
    }

    let mut files = vec![PackageFile {
        name,
        kind: IncidentSourceKind::ReproNotes,
        payload,
        trace_fingerprint: failure.trace_fingerprint,
    }];
    let command = if let Some((bytes, _)) = schedule {
        files.push(PackageFile {
            name: "scenario.schedule",
            kind: IncidentSourceKind::TraceLog,
            payload: bytes,
            trace_fingerprint: failure.trace_fingerprint,
        });
        package_command(
            "frankenlab",
            &["replay", name, "--schedule", "scenario.schedule"],
        )
    } else {
        let seed = failure.seed.to_string();
        package_command("frankenlab", &["run", name, "--seed", &seed])
    };
    let config = LabConfigSummary::from_config(&scenario.to_lab_config());
    let determinism = IncidentDeterminism {
        seed: Some(failure.seed),
        schedule_seed: None,
        virtual_time_nanos: None,
        config_hash: package_config_hash(config.config_hash()),
        feature_flags: compiled_feature_flags()
            .into_iter()
            .map(ToString::to_string)
            .collect(),
        target_triple: target_triple(),
    };
    let package = new_package(&scenario.id, &files, command, determinism, None)?;
    Ok((
        FailurePackage {
            package,
            failure_signature: Some(failure.signature),
        },
        files,
    ))
}

/// Keeps a crashpack as evidence. It names its program only by a command.
fn crashpack_package(
    raw: Vec<u8>,
    pack: CrashPackFile,
) -> Result<(FailurePackage, Vec<PackageFile>), String> {
    pack.manifest
        .validate()
        .map_err(|error| format!("Crashpack not readable: {error}"))?;
    let config = pack.manifest.config;
    let replay = pack
        .replay
        .unwrap_or_else(|| ReplayCommand::from_config(&config));
    let command = IncidentCommand {
        program: replay.program,
        args: replay.args,
        env: replay
            .env
            .into_iter()
            .map(|var| IncidentEnvVar {
                key: var.key,
                value: var.value,
            })
            .collect(),
        working_dir: ".".to_string(),
    };
    let determinism = IncidentDeterminism {
        seed: Some(config.seed),
        schedule_seed: None,
        virtual_time_nanos: None,
        config_hash: package_config_hash(config.config_hash),
        // A crashpack records neither the features nor the target of its build.
        feature_flags: Vec::new(),
        target_triple: "unknown".to_string(),
    };
    let files = vec![PackageFile {
        name: "crashpack.json",
        kind: IncidentSourceKind::CrashPack,
        payload: raw,
        trace_fingerprint: pack.manifest.fingerprint,
    }];
    let id = format!("crashpack-{:016x}", pack.manifest.fingerprint);
    let package = new_package(&id, &files, command, determinism, config.commit_hash)?;
    Ok((
        FailurePackage {
            package,
            failure_signature: None,
        },
        files,
    ))
}

#[allow(clippy::needless_pass_by_value)]
fn cmd_package(args: PackageArgs, json: bool) -> Result<(), String> {
    let raw = fs::read(&args.input)
        .map_err(|error| format!("Failed to read {}: {error}", args.input.display()))?;
    let (package, files) = if let Ok(pack) = serde_json::from_slice::<CrashPackFile>(&raw) {
        if args.seed.is_some() || args.schedule.is_some() || args.resolve_includes {
            return Err(
                "--seed, --schedule and --resolve-includes need a scenario, not a crashpack"
                    .to_string(),
            );
        }
        crashpack_package(raw, pack)?
    } else {
        scenario_package(&args, raw)?
    };

    let output = args.out.join("package.json");
    let text = serde_json::to_string_pretty(&package)
        .map_err(|error| format!("Cannot encode the package: {error}"))?;
    fs::create_dir_all(&args.out)
        .map_err(|error| format!("Cannot create {}: {error}", args.out.display()))?;
    require_new_output(&output)?;
    for file in &files {
        require_new_output(&args.out.join(file.name))?;
    }
    for file in &files {
        write_new_file(&args.out.join(file.name), &file.payload)?;
    }
    // The package comes last: a folder without it is not one.
    write_new_file(&output, text.as_bytes())?;

    let command = command_text(&package.package.command);
    if json {
        let report = serde_json::json!({
            "package": output.display().to_string(),
            "package_id": package.package.package_id,
            "failure_signature": package.failure_signature,
            "seed": package.package.determinism.seed,
            "sources": files.iter().map(|file| file.name).collect::<Vec<_>>(),
            "command": command,
        });
        println!("{}", pretty_json_or(&report, "{}"));
    } else {
        println!("Package: {}", output.display());
        println!("Command: {command}");
        if let Some(signature) = &package.failure_signature {
            println!("Failure: {}", signature_text(signature));
            println!("Next: frankenlab minimize {}", output.display());
        } else {
            println!("Failure: not replayed; a crashpack does not hold its program");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Demo
// ---------------------------------------------------------------------------

fn cmd_demo(args: DemoArgs, json: bool) -> Result<(), String> {
    let stage = args.stage.unwrap_or(DemoStage::All);
    let scenarios_dir = find_scenarios_dir()?;

    match stage {
        DemoStage::Validate => {
            println!("=== Demo: Validating example scenarios ===\n");
            demo_validate_all(&scenarios_dir, json)?;
        }
        DemoStage::Run => {
            println!("=== Demo: Running example scenarios ===\n");
            demo_run_scenarios(&scenarios_dir, json)?;
        }
        DemoStage::Explore => {
            println!("=== Demo: Exploring seeds for bug discovery ===\n");
            demo_explore(&scenarios_dir, json)?;
        }
        DemoStage::All => {
            println!("=== FrankenLab Demo Pipeline ===\n");

            println!("Step 1/3: Validating scenarios...\n");
            demo_validate_all(&scenarios_dir, json)?;

            println!("\nStep 2/3: Running scenarios...\n");
            demo_run_scenarios(&scenarios_dir, json)?;

            println!("\nStep 3/3: Exploring seeds...\n");
            demo_explore(&scenarios_dir, json)?;

            println!("\n=== Demo complete! ===");
            println!("Every scenario is valid and gave the result it is expected to give.");
        }
    }

    Ok(())
}

fn find_scenarios_dir() -> Result<PathBuf, String> {
    // Check relative to current directory
    let candidates = [
        PathBuf::from("examples/scenarios"),
        PathBuf::from("frankenlab/examples/scenarios"),
        PathBuf::from("scenarios"),
    ];

    for candidate in &candidates {
        if candidate.is_dir() {
            return Ok(candidate.clone());
        }
    }

    Err(
        "Could not find scenarios directory. Expected one of: examples/scenarios, \
         frankenlab/examples/scenarios, scenarios"
            .to_string(),
    )
}

fn demo_validate_all(dir: &Path, json: bool) -> Result<(), String> {
    let yamls = collect_yaml_files(dir)?;
    if yamls.is_empty() {
        return Err(format!("No YAML scenarios found in {}", dir.display()));
    }

    for path in &yamls {
        let name = path.file_stem().unwrap_or_default().to_string_lossy();
        print!("  Validating {name}... ");
        io::stdout().flush().ok();

        let result = cmd_validate(
            ValidateArgs {
                scenario: path.clone(),
                resolve_includes: false,
            },
            json,
        );

        match result {
            Ok(()) => {
                if !json {
                    println!("OK");
                }
            }
            Err(e) => {
                println!("FAILED: {e}");
                return Err(format!("Validation failed for {name}"));
            }
        }
    }

    Ok(())
}

/// The result that a scenario must give in the demo.
fn expected_result(scenario: &Scenario) -> &str {
    scenario
        .metadata
        .get("expect")
        .map_or("pass", String::as_str)
}

/// Runs every scenario, and fails at the end if one of them did not give the
/// result that its file expects.
fn demo_run_scenarios(dir: &Path, json: bool) -> Result<(), String> {
    let yamls = collect_yaml_files(dir)?;
    if yamls.is_empty() {
        return Err(format!("No YAML scenarios found in {}", dir.display()));
    }
    let mut unexpected = Vec::new();

    for path in &yamls {
        let name = path.file_stem().unwrap_or_default().to_string_lossy();
        println!("--- {name} ---");
        match demo_run_scenario(path, json) {
            Ok(found) => println!("  Result: {found}, as expected\n"),
            Err(e) => {
                println!("  UNEXPECTED: {e}\n");
                unexpected.push(name.into_owned());
            }
        }
    }

    if unexpected.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{} of {} scenarios did not give the expected result: {}",
        unexpected.len(),
        yamls.len(),
        unexpected.join(", ")
    ))
}

fn demo_run_scenario(path: &Path, json: bool) -> Result<String, String> {
    let scenario = load_scenario(path, false)?;
    let result = ScenarioRunner::run(&scenario).map_err(runner_error_message)?;
    let bindings = ScenarioRunner::participant_bindings(&scenario);
    println!("{}", format_run_result(&result, &bindings, json));

    let found = signature_text(&run_signature(&scenario, &result));
    let expected = expected_result(&scenario);
    if found == expected {
        return Ok(found);
    }
    // A JSON string is also a quoted YAML string.
    let line = serde_json::json!({ "expect": found });
    Err(format!(
        "expected {expected}, found {found}\n  If {found} is right, put this into {}: metadata: {line}",
        path.display()
    ))
}

fn demo_explore(dir: &Path, json: bool) -> Result<(), String> {
    let mut yamls = collect_yaml_files(dir)?;
    if yamls.is_empty() {
        return Err("No scenarios available for exploration".to_string());
    }
    // The simplest scenario comes first. One that is expected to fail shows
    // nothing new under other seeds.
    yamls.sort_by_key(|path| !path.ends_with("01_race_condition.yaml"));
    let passes =
        |path: &PathBuf| load_scenario(path, false).is_ok_and(|s| expected_result(&s) == "pass");
    let Some(scenario) = yamls.into_iter().find(passes) else {
        println!("No scenario is expected to pass, so none is explored.");
        return Ok(());
    };

    println!("Exploring 50 seeds on {}...\n", scenario.display());
    cmd_explore(
        ExploreArgs {
            scenario,
            resolve_includes: false,
            seeds: 50,
            start_seed: 0,
            exact_options: ExactExploreArgs::default(),
        },
        json,
    )
}

fn collect_yaml_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("Cannot read {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .is_some_and(|ext| ext == "yaml" || ext == "yml")
        })
        .collect();
    paths.sort();
    Ok(paths)
}

// ---------------------------------------------------------------------------
// Trace recover
// ---------------------------------------------------------------------------

/// Result of a [`cmd_trace_recover`] journal scan: the recorded epochs plus,
/// when recovery succeeds, the restored epoch and its decoded bytes.
type RecoverOutcome = Result<(Vec<u64>, Option<(u64, Vec<u8>)>), DurableJournalError>;

/// Restore a crash-durable RaptorQ trace journal from the stripe files that
/// survived a crash.
///
/// Wraps [`DurableTraceJournal`]: given only a journal directory, it finds the
/// newest still-decodable checkpoint epoch (or a `--epoch`-selected one), runs
/// the real RaptorQ decoder over the surviving stripes, and reconstructs the
/// original checkpoint bytes — tolerating the loss of any minority of stripe
/// files. With `--output`, the recovered bytes are written to disk; otherwise a
/// recovery summary is reported. Returns an error (nonzero exit) when no
/// recorded epoch still recovers.
#[allow(clippy::needless_pass_by_value)]
fn cmd_trace_recover(args: TraceRecoverArgs, json: bool) -> Result<(), String> {
    if args.stripe_count == 0 {
        return Err("--stripe-count must be at least 1".to_string());
    }

    let journal = DurableTraceJournal::new(DurableTraceJournalConfig {
        directory: args.journal_dir.clone(),
        // `encoding`/`repair_count` are write-path only; recovery reads the
        // persisted object-params record for the decode layout.
        encoding: EncodingConfig::default(),
        repair_count: 0,
        stripe_count: args.stripe_count,
    });

    let runtime = RuntimeBuilder::current_thread()
        .build()
        .map_err(|e| format!("build runtime: {e}"))?;

    let selected_epoch = args.epoch;
    let outcome: RecoverOutcome = runtime.block_on(runtime.handle().spawn(async move {
        let recorded = journal.recorded_epochs().await?;
        let restored = match selected_epoch {
            Some(epoch) => Some((epoch, journal.recover_epoch(epoch).await?)),
            None => journal.recover_latest().await?,
        };
        Ok((recorded, restored))
    }));

    let (recorded, restored) = outcome.map_err(|e| format!("trace-recover: {e}"))?;

    let written = match (&args.output, &restored) {
        (Some(path), Some((_, bytes))) => {
            fs::write(path, bytes)
                .map_err(|e| format!("write recovered trace to {}: {e}", path.display()))?;
            Some(path.clone())
        }
        _ => None,
    };

    if json {
        let report = serde_json::json!({
            "journal_dir": args.journal_dir.display().to_string(),
            "stripe_count": args.stripe_count,
            "recorded_epochs": recorded,
            "recovered": restored.is_some(),
            "epoch": restored.as_ref().map(|(epoch, _)| *epoch),
            "bytes": restored.as_ref().map(|(_, bytes)| bytes.len()),
            "output": written.as_ref().map(|p| p.display().to_string()),
        });
        println!("{}", pretty_json_or(&report, ""));
    } else if let Some((epoch, bytes)) = &restored {
        let suffix = written
            .as_ref()
            .map_or_else(String::new, |path| format!("; wrote {}", path.display()));
        println!(
            "Recovered epoch {epoch} from {} ({} bytes, {} recorded epoch(s)){suffix}",
            args.journal_dir.display(),
            bytes.len(),
            recorded.len()
        );
    } else {
        println!(
            "No recoverable checkpoint in {} ({} recorded epoch(s))",
            args.journal_dir.display(),
            recorded.len()
        );
    }

    if restored.is_some() {
        Ok(())
    } else {
        Err("no recoverable checkpoint found".to_string())
    }
}

// ---------------------------------------------------------------------------
// LDFI (lineage-driven fault injection)
// ---------------------------------------------------------------------------

/// Builds the LDFI report for a recorded trace: extract the lineage, take the
/// fault-able causal cone of each outcome-kind event as a derivation, enumerate
/// the minimal breaking hypotheses, and pair them with the blind-chaos baseline.
/// Pure and deterministic — the `cmd_ldfi` wrapper only adds file IO and output.
fn run_ldfi(
    trace: &[TraceEvent],
    outcome_kind: &str,
    outcome_contains: Option<&str>,
    budget: HittingSetBudget,
) -> Result<LdfiReport, String> {
    let kind = TraceEventKind::ALL
        .iter()
        .copied()
        .find(|k| k.stable_name() == outcome_kind)
        .ok_or_else(|| format!("unknown outcome kind '{outcome_kind}'"))?;
    let graph = support_graph_for(trace, TraceLineageConfig::default(), |ev| {
        ev.kind == kind
            && outcome_contains
                .is_none_or(|sub| matches!(&ev.data, TraceData::Message(m) if m.contains(sub)))
    });
    if graph.is_empty() {
        return Err(format!(
            "no outcome events of kind '{outcome_kind}' in the trace"
        ));
    }
    let result = graph.minimal_hitting_sets(budget);
    Ok(ldfi_report(&result, blind_chaos_single_fault_count(trace)))
}

fn cmd_ldfi(args: &LdfiArgs, json: bool) -> Result<(), String> {
    if args.depth == 0 {
        return Err("--depth must be at least 1".to_string());
    }
    let content = fs::read_to_string(&args.trace)
        .map_err(|e| format!("read trace {}: {e}", args.trace.display()))?;
    let trace: Vec<TraceEvent> = serde_json::from_str(&content)
        .map_err(|e| format!("parse trace {}: {e}", args.trace.display()))?;

    let report = run_ldfi(
        &trace,
        &args.outcome_kind,
        args.outcome_contains.as_deref(),
        HittingSetBudget {
            max_depth: args.depth,
            max_hypotheses: args.max_hypotheses,
        },
    )?;

    if json {
        println!("{}", pretty_json_or(&report, ""));
    } else {
        let certificate = report.coverage_certificate.map_or_else(String::new, |k| {
            format!(", coverage certificate: no <= {k}-fault counterexample")
        });
        println!(
            "LDFI: {} fault hypothes(es) vs {} blind-chaos single-fault experiments, depth {}{}",
            report.hypotheses.len(),
            report.blind_chaos_single_fault_experiments,
            report.max_depth,
            certificate,
        );
        for (i, hypothesis) in report.hypotheses.iter().enumerate() {
            println!("  #{i}: {hypothesis:?}");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn main() -> ExitCode {
    let cli = Cli::parse();

    let result = match cli.command {
        Command::Run(args) => cmd_run(args, cli.json),
        Command::Validate(args) => cmd_validate(args, cli.json),
        Command::Replay(args) => cmd_replay(args, cli.json),
        Command::Explore(args) => cmd_explore(args, cli.json),
        Command::Cancel(args) => cmd_cancel(args, cli.json),
        Command::Minimize(args) => cmd_minimize(args, cli.json),
        Command::Package(args) => cmd_package(args, cli.json),
        Command::Demo(args) => cmd_demo(args, cli.json),
        Command::TraceRecover(args) => cmd_trace_recover(args, cli.json),
        Command::Ldfi(args) => cmd_ldfi(&args, cli.json),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("Error: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::lab::scenario::{FaultAction, FaultEvent};
    use asupersync::trace::IncidentReplayCanonicalization;
    use asupersync::trace::replay::TraceMetadata;

    #[test]
    fn include_resolution_is_an_explicit_option_on_every_scenario_command() {
        for command in ["run", "validate", "replay", "explore", "cancel", "minimize"] {
            for resolve in [false, true] {
                let mut arguments = vec!["frankenlab", command, "scenario.yaml"];
                if resolve {
                    arguments.push("--resolve-includes");
                }
                let cli = Cli::try_parse_from(arguments).expect("parse scenario command");
                let actual = match cli.command {
                    Command::Run(args) => args.resolve_includes,
                    Command::Validate(args) => args.resolve_includes,
                    Command::Replay(args) => args.resolve_includes,
                    Command::Explore(args) => args.resolve_includes,
                    Command::Cancel(args) => args.resolve_includes,
                    Command::Minimize(args) => args.resolve_includes,
                    _ => panic!("expected scenario command"),
                };
                assert_eq!(actual, resolve, "{command}");
            }
        }
    }

    #[test]
    fn cancellation_command_parses_campaign_bounds_and_json() {
        let cli = Cli::try_parse_from([
            "frankenlab",
            "cancel",
            "scenario.yaml",
            "--seed",
            "17",
            "--max-runs",
            "8",
            "--max-polls",
            "128",
            "--max-steps",
            "500",
            "--keep-going",
            "--json",
        ])
        .expect("parse cancellation campaign");
        assert!(cli.json);
        let Command::Cancel(args) = cli.command else {
            panic!("expected cancellation command");
        };
        assert_eq!(args.scenario, PathBuf::from("scenario.yaml"));
        assert_eq!(args.seed, Some(17));
        assert_eq!(args.max_runs, 8);
        assert_eq!(args.max_poll_points, 128);
        assert_eq!(args.max_steps, 500);
        assert!(args.keep_going);
    }

    fn cancellation_fixture() -> Scenario {
        parse_scenario(
            Path::new("cancellation.yaml"),
            r#"id: cancellation-cli
lab:
  seed: 17
  worker_count: 2
chaos:
  preset: "off"
participants:
  - name: swarm
    role: swarm
    properties:
      tasks: 2
cancellation:
  strategy: all_points
"#,
        )
        .expect("parse cancellation fixture")
    }

    #[test]
    fn cancellation_command_reports_real_completed_coverage() {
        let report = ScenarioRunner::run_cancellation_campaign(
            &cancellation_fixture(),
            None,
            ScenarioCancellationLimits::default(),
        )
        .expect("execute cancellation campaign");
        assert!(report.passed(), "{}", format_cancel_result(&report, false));
        assert!(
            report.trials.len() > 1,
            "must execute actual cancellation trials"
        );
        assert!(cancellation_command_result(&report).is_ok());
        let text = format_cancel_result(&report, false);
        assert!(
            text.contains("Cancellation campaign: cancellation-cli [PASS]"),
            "{text}"
        );
        assert!(text.contains("Untested selected boundaries: 0"), "{text}");
        let json: serde_json::Value =
            serde_json::from_str(&format_cancel_result(&report, true)).expect("JSON report");
        assert_eq!(json["schema"], "asupersync.scenario-cancellation.v1");
        assert_eq!(json["boundary"], "scheduler_poll_opportunity");
        assert_eq!(json["passed"], true);
        assert_eq!(json["remaining_trials"], 0);
        assert_eq!(json["replay_traces_retained"], false);
    }

    #[test]
    fn cancellation_command_fails_when_selected_boundaries_remain_untested() {
        let limits = ScenarioCancellationLimits {
            max_runs: 1,
            ..ScenarioCancellationLimits::default()
        };
        let report =
            ScenarioRunner::run_cancellation_campaign(&cancellation_fixture(), None, limits)
                .expect("execute bounded cancellation campaign");
        assert_eq!(report.trials.len(), 1);
        assert!(report.remaining_trials() > 0);
        assert!(cancellation_command_result(&report).is_err());
        let text = format_cancel_result(&report, false);
        assert!(text.contains("[FAIL]"), "{text}");
        assert!(text.contains("Termination: run_limit"), "{text}");
        let json: serde_json::Value =
            serde_json::from_str(&format_cancel_result(&report, true)).expect("JSON report");
        assert_eq!(json["passed"], false);
        assert_eq!(json["attempted_trials"], 1);
        assert_eq!(json["remaining_trials"], report.remaining_trials());
    }

    #[test]
    fn cancellation_command_does_not_pass_empty_or_record_only_campaigns() {
        let empty = parse_scenario(
            Path::new("empty.yaml"),
            "id: empty-cancellation\ncancellation:\n  strategy: all_points\n",
        )
        .unwrap();
        let mut record_only = cancellation_fixture();
        record_only.cancellation.as_mut().unwrap().strategy =
            asupersync::lab::scenario::CancellationStrategy::Never;
        for scenario in [empty, record_only] {
            let report = ScenarioRunner::run_cancellation_campaign(
                &scenario,
                None,
                ScenarioCancellationLimits::default(),
            )
            .expect("record baseline");
            assert!(report.trials.is_empty());
            assert!(cancellation_command_result(&report).is_err());
            assert!(format_cancel_result(&report, false).contains("[FAIL]"));
        }
    }

    #[test]
    fn cancellation_command_fails_when_baseline_capture_is_truncated() {
        let limits = ScenarioCancellationLimits {
            max_poll_points: 1,
            ..ScenarioCancellationLimits::default()
        };
        let report =
            ScenarioRunner::run_cancellation_campaign(&cancellation_fixture(), None, limits)
                .expect("run bounded baseline");
        assert!(report.trials.is_empty());
        assert!(cancellation_command_result(&report).is_err());
        let json: serde_json::Value =
            serde_json::from_str(&format_cancel_result(&report, true)).expect("JSON report");
        assert_eq!(json["termination"], "capture_limit");
        assert_eq!(json["passed"], false);
    }

    #[test]
    fn runner_error_message_replay_divergence_preserves_stable_code() {
        use asupersync::lab::scenario_runner::TraceCertificateSnapshot;

        let message = runner_error_message(ScenarioRunnerError::ReplayDivergence {
            seed: 17,
            first: TraceCertificateSnapshot {
                event_hash: 10,
                schedule_hash: 20,
                steps: 30,
                trace_fingerprint: 40,
            },
            second: TraceCertificateSnapshot {
                event_hash: 11,
                schedule_hash: 21,
                steps: 31,
                trace_fingerprint: 41,
            },
        });

        assert!(message.starts_with("[ASUP-E401] Replay divergence at seed 17:"));
    }

    #[test]
    fn format_run_result_flags_empty_runs_and_reports_participant_bindings() {
        let path = Path::new("inline.yaml");
        let empty = parse_scenario(path, "id: empty-run\n").expect("parse empty scenario");
        let result = ScenarioRunner::run(&empty).expect("run empty scenario");
        let bindings = ScenarioRunner::participant_bindings(&empty);
        let text = format_run_result(&result, &bindings, false);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[2], "Steps: 0 (no workload ran)", "{text}");
        assert_eq!(lines[3], "Faults injected: 0", "{text}");
        assert!(!text.contains("Participants:"), "{text}");

        let bound = parse_scenario(
            path,
            "id: bound-run\nparticipants:\n  - name: alice\n    role: sender\n  - name: bob\n    role: receiver\n  - name: carol\n    role: coordinator\n",
        )
        .expect("parse bound scenario");
        let result = ScenarioRunner::run(&bound).expect("run bound scenario");
        let bindings = ScenarioRunner::participant_bindings(&bound);
        let text = format_run_result(&result, &bindings, false);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[2],
            format!("Steps: {}", result.lab_report.steps_total),
            "{text}"
        );
        assert!(result.lab_report.steps_total > 0, "{text}");
        assert_eq!(
            lines[3], "Participants: 2 bound (sender, receiver), 1 unbound (coordinator)",
            "{text}"
        );
        assert_eq!(lines[4], "Faults injected: 0", "{text}");

        // The JSON form is the run result plus whether anything ran and what
        // was bound.
        assert_eq!(
            format_run_result(&result, &bindings, true),
            pretty_json_or(&result.to_json_with_bindings(&bindings), "{}")
        );
        let json: serde_json::Value =
            serde_json::from_str(&format_run_result(&result, &bindings, true)).expect("JSON");
        assert_eq!(json["workload_ran"], true);
        assert_eq!(json["participant_bindings"]["unbound"][0]["name"], "carol");
    }

    #[test]
    fn explore_and_replay_say_when_no_workload_ran() {
        let path = Path::new("inline.yaml");
        for (yaml, basis, distinct, line, ran) in [
            (
                "id: empty-run\n",
                "empty",
                0,
                "Distinct schedules: 0 (no workload ran)",
                false,
            ),
            (
                "id: two-orders\nparticipants:\n  - {name: a, role: sender, properties: {messages: 1}}\n  - {name: b, role: sender, properties: {messages: 1}}\n  - {name: c, role: receiver, properties: {capacity: 1}}\n",
                "trace",
                2,
                "Distinct schedules: 2",
                true,
            ),
        ] {
            let scenario = parse_scenario(path, yaml).expect("parse scenario");
            let explored = ScenarioRunner::explore_seeds(&scenario, 0, 100).expect("explore");
            let text = format_explore_result(&explored, false);
            assert_eq!(text.lines().nth(3), Some(line), "{text}");
            let json: serde_json::Value =
                serde_json::from_str(&format_explore_result(&explored, true)).expect("JSON");
            assert_eq!(json["fingerprint_basis"], basis);
            assert_eq!(json["distinct_schedules"], distinct);

            let replayed = ScenarioRunner::validate_replay(&scenario).expect("replay");
            let text = format_replay_result(path, &replayed, false);
            assert!(text.starts_with("Replay verified: "), "{text}");
            assert_eq!(text.ends_with(" (no workload ran)"), !ran, "{text}");
            let json: serde_json::Value =
                serde_json::from_str(&format_replay_result(path, &replayed, true)).expect("JSON");
            assert_eq!(json["deterministic"], true);
            assert_eq!(json["fingerprint_basis"], basis);
            assert_eq!(json["steps"].as_u64().map(|steps| steps > 0), Some(ran));
        }
    }

    #[test]
    fn a_replay_says_whether_the_scenario_passed() {
        let path = Path::new("inline.yaml");
        for (max_restarts, passed) in [(1, true), (0, false)] {
            let yaml = format!(
                "id: worker-fails-once\nparticipants:\n  - {{name: owner, role: supervisor, properties: {{max_restarts: {max_restarts}}}}}\n  - {{name: child, role: worker, properties: {{fail_times: 1}}}}\n"
            );
            let scenario = parse_scenario(path, &yaml).expect("parse scenario");
            let replayed = ScenarioRunner::validate_replay(&scenario).expect("replay");
            let text = format_replay_result(path, &replayed, false);
            assert!(text.starts_with("Replay verified: "), "{text}");
            assert_eq!(text.ends_with("\nThe scenario fails in both runs"), !passed);
            let json: serde_json::Value =
                serde_json::from_str(&format_replay_result(path, &replayed, true)).expect("JSON");
            assert_eq!(json["deterministic"], true);
            assert_eq!(json["passed"], passed, "{json}");
        }
    }

    #[test]
    fn an_exploration_without_a_seed_is_no_success() {
        let scenario = parse_scenario(Path::new("inline.yaml"), "id: nothing\n").expect("parse");
        let status = |seeds| {
            let result = ScenarioRunner::explore_seeds(&scenario, 0, seeds).expect("explore");
            let text = format_explore_result(&result, false);
            text.lines().next().expect("a first line").to_string()
        };
        assert_eq!(status(1), "Exploration: nothing [PASS]");
        assert_eq!(status(0), "Exploration: nothing [FAIL]");
    }

    #[test]
    fn ldfi_cli_core_finds_single_shared_fault() {
        use asupersync::remote::NodeId;
        use asupersync::trace::distributed::{LogicalTime, VectorClock};
        use asupersync::types::Time;

        let net = NodeId::new("net");
        let a = NodeId::new("a");
        let b = NodeId::new("b");
        let mut send = VectorClock::new();
        send.increment(&net);
        let mut ack_a = send.clone();
        ack_a.increment(&a);
        let mut ack_b = send.clone();
        ack_b.increment(&b);
        let mut ok_a = ack_a.clone();
        ok_a.increment(&a);
        let mut ok_b = ack_b.clone();
        ok_b.increment(&b);

        let trace = vec![
            TraceEvent::io_result(1, Time::ZERO, 10, 4)
                .with_logical_time(LogicalTime::Vector(send)),
            TraceEvent::io_ready(2, Time::ZERO, 20, 1)
                .with_logical_time(LogicalTime::Vector(ack_a)),
            TraceEvent::io_ready(3, Time::ZERO, 30, 1)
                .with_logical_time(LogicalTime::Vector(ack_b)),
            TraceEvent::user_trace(10, Time::ZERO, "delivered-a")
                .with_logical_time(LogicalTime::Vector(ok_a)),
            TraceEvent::user_trace(11, Time::ZERO, "delivered-b")
                .with_logical_time(LogicalTime::Vector(ok_b)),
        ];

        let budget = HittingSetBudget {
            max_depth: 3,
            max_hypotheses: 64,
        };
        let report = run_ldfi(&trace, "user_trace", None, budget).expect("report");
        assert_eq!(report.hypotheses[0], vec![1u64]);
        assert_eq!(report.blind_chaos_single_fault_experiments, 3);
        assert_eq!(report.coverage_certificate, None);
        assert_eq!(report.schema, "ldfi-report-v1");

        let json = serde_json::to_string(&report).expect("serialize");
        let back: LdfiReport = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, report);

        // Unknown outcome kind and a kind with no matching events are clean errors.
        assert!(run_ldfi(&trace, "bogus-kind", None, budget).is_err());
        assert!(run_ldfi(&trace, "down_delivered", None, budget).is_err());
    }

    fn disk_pressure_fault(at_ms: u64, path: &str) -> FaultEvent {
        let mut args = BTreeMap::new();
        args.insert("path".to_string(), serde_json::json!(path));
        args.insert("bytes".to_string(), serde_json::json!(1024));
        FaultEvent {
            at_ms,
            action: FaultAction::DiskPressure,
            args,
        }
    }

    #[test]
    fn fault_index_elements_round_trip_and_sort() {
        let elements = vec![
            ScenarioElement::AdvanceTime { nanos: 4 },
            ScenarioElement::AdvanceTime { nanos: 2 },
            ScenarioElement::AdvanceTime { nanos: 4 },
        ];

        assert_eq!(fault_indices_from_elements(&elements), vec![1, 3]);
    }

    /// A run with these failures; without any it passed.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "it stands in for a replay, which can fail to run"
    )]
    fn gave(failures: &[&str]) -> Result<Replay, String> {
        Ok(Replay {
            signature: failures.iter().map(ToString::to_string).collect(),
            seed: 7,
            schedule_hash: 11,
            trace_fingerprint: 13,
        })
    }

    fn breaks_if(broken: bool) -> Result<Replay, String> {
        gave(if broken { &["broken"] } else { &[] })
    }

    fn needs_1_and_4(indices: &[usize]) -> Result<Replay, String> {
        breaks_if(indices.contains(&1) && indices.contains(&4))
    }

    #[test]
    fn minimize_fault_indices_recovers_required_fault_pair() {
        let outcome =
            minimize_fault_indices(6, 0, None, needs_1_and_4).expect("full fault set fails");

        assert_eq!(outcome.minimized_fault_indices, vec![1, 4]);
        assert_eq!(outcome.minimized_fault_count, 2);
        assert_eq!(outcome.removed_fault_count, 4);
        assert!(outcome.verified_still_failing);
        assert!(!outcome.budget_exhausted);
        assert_eq!(outcome.failure_signature, ["broken"]);
        assert_eq!((outcome.seed, outcome.schedule_hash), (7, 11));
    }

    #[test]
    fn minimize_fault_indices_is_deterministic() {
        let outcome = || {
            let outcome = minimize_fault_indices(7, 0, None, needs_1_and_4);
            serde_json::to_string(&outcome.expect("full fault set fails")).expect("serializes")
        };

        assert_eq!(outcome(), outcome());
    }

    #[test]
    fn minimize_fault_indices_runs_the_result_again_and_counts_every_run() {
        let mut runs = Vec::new();
        let outcome = minimize_fault_indices(6, 0, None, |indices| {
            runs.push(indices.to_vec());
            needs_1_and_4(indices)
        })
        .expect("full fault set fails");

        assert_eq!(runs[..2], [vec![0, 1, 2, 3, 4, 5], vec![0, 1, 2, 3, 4, 5]]);
        assert_eq!(runs[runs.len() - 2..], [vec![1, 4], vec![1, 4]]);
        assert_eq!(outcome.confirmations, 2);
        assert_eq!(outcome.replay_attempts, runs.len());
        // Everything between is a candidate, reported with its own verdict.
        let candidates = &runs[2..runs.len() - 2];
        assert_eq!(outcome.candidates.len(), candidates.len());
        for (candidate, ran) in outcome.candidates.iter().zip(candidates) {
            assert_eq!(&candidate.fault_indices, ran);
            assert_eq!(
                candidate.same_failure,
                ran.contains(&1) && ran.contains(&4),
                "{ran:?}"
            );
        }
        assert!(outcome.candidates.iter().any(|found| found.same_failure));
        assert!(outcome.candidates.iter().any(|found| !found.same_failure));
    }

    #[test]
    fn minimize_fault_indices_drops_every_fault_that_does_not_matter() {
        for fault_count in [1, 5] {
            let outcome = minimize_fault_indices(fault_count, 0, None, |_| breaks_if(true))
                .expect("full fault set fails");
            assert_eq!(outcome.minimized_fault_indices, [0_usize; 0]);
            assert_eq!(outcome.removed_fault_count, fault_count);
            assert_eq!(outcome.candidates.len(), 1);
        }
    }

    #[test]
    fn minimize_fault_indices_keeps_every_failure_of_the_original() {
        // Fault 1 breaks one thing and fault 3 another; each alone still fails.
        let outcome = minimize_fault_indices(5, 0, None, |indices| {
            let broken = [(1, "left"), (3, "right")]
                .into_iter()
                .filter(|(fault, _)| indices.contains(fault))
                .map(|(_, name)| name)
                .collect::<Vec<_>>();
            gave(&broken)
        })
        .expect("full fault set fails");

        assert_eq!(outcome.minimized_fault_indices, vec![1, 3]);
        assert_eq!(outcome.failure_signature, ["left", "right"]);
    }

    #[test]
    fn minimize_fault_indices_refuses_a_failure_that_does_not_repeat() {
        // Fails once, then passes.
        let mut runs = 0;
        let error = minimize_fault_indices(3, 0, None, |_| {
            runs += 1;
            breaks_if(runs == 1)
        })
        .expect_err("a failure seen once is not verified");
        assert_eq!(runs, 2, "nothing is minimized after that");
        assert!(error.contains("not stable"), "{error}");
        assert!(
            error.contains("fail:broken") && error.contains("pass"),
            "{error}"
        );

        // The small list fails when it is found, and not when it is confirmed.
        let mut found = false;
        let error = minimize_fault_indices(3, 0, None, |indices| {
            let small = indices == [1];
            let again = small && found;
            found |= small;
            breaks_if(indices.contains(&1) && !again)
        })
        .expect_err("a result seen once is not verified");
        assert!(found);
        assert!(error.contains("not confirmed"), "{error}");
    }

    #[test]
    fn minimize_fault_indices_compares_with_the_recorded_failure() {
        let recorded = ["other".to_string()];
        let error = minimize_fault_indices(6, 0, Some(&recorded), needs_1_and_4)
            .expect_err("another failure is not the recorded one");
        assert!(error.contains("fail:other"), "{error}");
        assert!(error.contains("fail:broken"), "{error}");

        let recorded = ["broken".to_string()];
        let outcome = minimize_fault_indices(6, 0, Some(&recorded), needs_1_and_4)
            .expect("the recorded failure is found");
        assert_eq!(outcome.minimized_fault_indices, vec![1, 4]);
    }

    #[test]
    fn minimize_fault_indices_does_not_take_a_broken_run_for_a_failure() {
        let outcome = minimize_fault_indices(3, 0, None, |indices| {
            if indices.len() < 3 {
                return Err("scenario is not valid".to_string());
            }
            breaks_if(true)
        })
        .expect("full fault set fails");
        assert_eq!(outcome.minimized_fault_indices, vec![0, 1, 2]);

        let error = minimize_fault_indices(3, 0, None, |_| Err("scenario is not valid".into()))
            .expect_err("nothing ran");
        assert_eq!(error, "scenario is not valid");
    }

    #[test]
    fn minimize_scenario_report_has_stable_json_shape() {
        let scenario = Scenario {
            id: "synthetic-minimize-schema".to_string(),
            faults: vec![
                disk_pressure_fault(10, "target/a"),
                disk_pressure_fault(20, "target/required"),
                disk_pressure_fault(30, "target/c"),
            ],
            ..Scenario::default()
        };

        let report = minimize_scenario_report(
            Path::new("synthetic.yaml"),
            &scenario,
            None,
            0,
            Some(77),
            |candidate| breaks_if(candidate.faults.iter().any(|fault| fault.at_ms == 20)),
        )
        .expect("required synthetic fault should keep scenario failing");

        assert_eq!(report.schema_version, 1);
        assert_eq!(report.input_kind, "scenario_yaml");
        assert_eq!(report.minimized_surface, "faults");
        assert_eq!(report.scenario, "synthetic.yaml");
        assert_eq!(report.scenario_id, "synthetic-minimize-schema");
        assert_eq!(report.per_replay_step_cap, Some(77));
        assert_eq!(report.outcome.minimized_fault_indices, vec![1]);
        assert_eq!(report.minimized_scenario.faults.len(), 1);
        assert_eq!(report.minimized_scenario.faults[0].at_ms, 20);
        assert_eq!(report.minimized_scenario.lab.max_steps, Some(77));

        let json = serde_json::to_value(&report).expect("report serializes");
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["input_kind"], "scenario_yaml");
        assert_eq!(json["minimized_surface"], "faults");
        assert_eq!(json["scenario_id"], "synthetic-minimize-schema");
        assert_eq!(json["per_replay_step_cap"], 77);
        assert_eq!(
            json["outcome"]["minimized_fault_indices"],
            serde_json::json!([1])
        );
        assert_eq!(
            json["minimized_scenario"]["faults"]
                .as_array()
                .expect("faults is an array")
                .len(),
            1
        );
    }

    #[test]
    fn minimize_fault_indices_budget_exhaustion_keeps_verified_result() {
        let outcome = minimize_fault_indices(4, 1, None, |indices| breaks_if(indices.contains(&2)))
            .expect("full fault set fails");

        assert_eq!(outcome.minimized_fault_indices, vec![0, 1, 2, 3]);
        assert_eq!(outcome.removed_fault_count, 0);
        assert!(outcome.verified_still_failing);
        assert!(outcome.budget_exhausted);
    }

    #[test]
    fn minimize_fault_indices_rejects_passing_input() {
        let err =
            minimize_fault_indices(3, 0, None, |_| breaks_if(false)).expect_err("input must fail");

        assert!(err.contains("does not currently fail"));
    }

    fn synthetic_incident_replay_package() -> IncidentReplayPackage {
        let crashpack = IncidentReplaySource {
            source_id: "crashpack-main".to_string(),
            role: IncidentReplaySourceRole::CrashPack,
            kind: IncidentSourceKind::CrashPack,
            artifact_path: Some("artifacts/crashpacks/main.json".to_string()),
            content_hash: format!("sha256:{}", "a".repeat(64)),
            content_bytes: 256,
            trace_fingerprint: Some("trace-fingerprint-main".to_string()),
            provenance_edge: "capture->crashpack-main".to_string(),
        };
        let trace_log = IncidentReplaySource {
            source_id: "trace-log-main".to_string(),
            role: IncidentReplaySourceRole::TraceLog,
            kind: IncidentSourceKind::TraceLog,
            artifact_path: Some("artifacts/traces/main.json".to_string()),
            content_hash: format!("sha256:{}", "b".repeat(64)),
            content_bytes: 512,
            trace_fingerprint: Some("trace-fingerprint-main".to_string()),
            provenance_edge: "capture->trace-log-main".to_string(),
        };

        IncidentReplayPackage {
            schema_version: asupersync::trace::INCIDENT_REPLAY_PACKAGE_SCHEMA_VERSION,
            package_id: "incident-replay-v1:synthetic".to_string(),
            bundle_id: "bundle-synthetic".to_string(),
            bundle_fingerprint: 42,
            sources: vec![crashpack, trace_log],
            trace_metadata: TraceMetadata::new(17)
                .with_config_hash(99)
                .with_description("synthetic incident replay package"),
            command: IncidentCommand {
                program: "rch".to_string(),
                args: vec!["exec".to_string(), "--".to_string(), "cargo".to_string()],
                env: Vec::new(),
                working_dir: ".".to_string(),
            },
            determinism: IncidentDeterminism {
                seed: Some(17),
                schedule_seed: None,
                virtual_time_nanos: Some(0),
                config_hash: "config-hash".to_string(),
                feature_flags: vec!["extra-diagnostics".to_string()],
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
            },
            provenance: IncidentProvenance {
                capture_id: "capture-synthetic".to_string(),
                origin: "unit-test".to_string(),
                reporter: "frankenlab".to_string(),
                captured_commit: Some("0123456789abcdef".to_string()),
                related_bead_id: Some("asupersync-lab-dx-v2-n2v2fi.4".to_string()),
            },
            canonicalization: IncidentReplayCanonicalization {
                source_digest: 1,
                source_order: vec!["crashpack-main".to_string(), "trace-log-main".to_string()],
                trace_fingerprints: vec!["trace-fingerprint-main".to_string()],
                normalization_strategy: "synthetic-unit-fixture".to_string(),
            },
        }
    }

    /// The report on a package whose files are nowhere to be found.
    fn unexecuted_report(arguments: &[&str]) -> MinimizeIncidentReplayPackageReport {
        let start = ["frankenlab", "minimize", "synthetic-incident-package.json"];
        let cli = Cli::try_parse_from(start.iter().chain(arguments)).expect("arguments parse");
        let Command::Minimize(args) = cli.command else {
            panic!("expected minimize");
        };
        let failure = FailurePackage {
            package: synthetic_incident_replay_package(),
            failure_signature: Some(vec!["broken".to_string()]),
        };
        let (report, reproducer) = minimize_incident_replay_package_report(&args, &failure)
            .expect("a package without files still gets a report");
        assert!(reproducer.is_none());
        report
    }

    #[test]
    fn package_without_a_runnable_source_is_kept_as_evidence() {
        let report = unexecuted_report(&[]);

        assert_eq!(report.result, PackageResult::EvidenceRetainedNotExecuted);
        assert_eq!(report.input_kind, "incident_replay_package_json");
        assert_eq!(report.minimized_surface, "replay_package_sources");
        assert!(report.replay.is_none() && report.minimized_scenario.is_none());
        assert!(!report.verification.status.verified_still_failing);
        assert!(!report.verification.status.oracle_stable);
        // No run shows that a source or feature is not needed, so none is
        // removed.
        assert!(report.outcome.repro.is_none());
        assert_eq!(
            report.outcome.verdict,
            IncidentReplayMinimizationVerdict::Inconclusive
        );
        assert!(!report.config.shrink_feature_flags);
        for source in &report.sources {
            assert!(source.found.contains("file not read"), "{}", source.found);
        }

        let output = format_incident_minimize_result(&report);
        assert!(output.contains("Result: evidence retained, not executed"));
        assert!(output.contains("Verified still failing: no"));
        assert!(output.contains("Recorded features that this binary lacks: extra-diagnostics"));
        assert!(output.contains("Recorded command (not run): rch exec -- cargo"));
    }

    #[test]
    fn package_report_has_stable_json_projection() {
        let arguments = ["--max-replays", "8", "--timeout", "55"];
        let json = || {
            serde_json::to_string_pretty(&unexecuted_report(&arguments)).expect("report serializes")
        };
        assert_eq!(json(), json());

        let value: serde_json::Value = serde_json::from_str(&json()).expect("report JSON parses");
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["input_kind"], "incident_replay_package_json");
        assert_eq!(value["minimized_surface"], "replay_package_sources");
        assert_eq!(value["package"], "synthetic-incident-package.json");
        assert_eq!(value["package_id"], "incident-replay-v1:synthetic");
        assert_eq!(value["per_replay_step_cap"], 55);
        assert_eq!(value["config"]["step_budget"], 8);
        assert_eq!(value["config"]["shrink_feature_flags"], false);
        assert_eq!(value["result"], "evidence_retained_not_executed");
        assert_eq!(value["recorded_failure_signature"][0], "broken");
        assert_eq!(value["missing_feature_flags"][0], "extra-diagnostics");
        assert_eq!(value["command"], "rch exec -- cargo");
        assert_eq!(value["verification"]["emitted_repro"], false);
        assert_eq!(value["verification"]["verified_still_failing"], false);
        assert_eq!(value["verification"]["oracle_stable"], false);
        assert_eq!(value["outcome"]["verdict"], "inconclusive");
    }

    #[test]
    fn package_command_is_one_safe_line() {
        let command = IncidentCommand {
            program: "cargo".to_string(),
            args: ["test", "", "a b", "it's", "$(id)", "x\n\u{1b}[2J"]
                .map(ToString::to_string)
                .to_vec(),
            env: vec![IncidentEnvVar {
                key: "SEED".to_string(),
                value: "4;2".to_string(),
            }],
            working_dir: ".".to_string(),
        };

        assert_eq!(
            command_text(&command),
            r"SEED='4;2' cargo test '' 'a b' 'it'\''s' '$(id)' 'x\n\u{1b}[2J'"
        );
    }

    #[test]
    fn package_sources_stay_in_the_folder_of_the_package() {
        for path in ["../secret", "/etc/hosts", "a/../../secret"] {
            let mut package = synthetic_incident_replay_package();
            package.sources[0].artifact_path = Some(path.to_string());
            let error = read_package_source(Path::new("folder"), &package.sources[0])
                .expect_err("the file is outside of the folder");
            assert_eq!(error, "path leaves the folder of the package", "{path}");
        }
    }

    #[test]
    fn incident_replay_package_verification_fails_closed_without_repro() {
        let package = synthetic_incident_replay_package();
        let oracle = IncidentReplayOracle {
            kind: IncidentOracleKind::Panic,
            expected_signal: "missing-required-source".to_string(),
            stable: true,
            required_source_roles: vec![IncidentReplaySourceRole::SupportBundle],
            required_trace_fingerprint: Some("missing-fingerprint".to_string()),
        };
        let outcome = minimize_incident_replay_package(
            &package,
            oracle.clone(),
            IncidentReplayMinimizationConfig {
                step_budget: 8,
                shrink_feature_flags: true,
            },
        );
        let verification = verify_incident_replay_package_repro(&oracle, &outcome);

        assert!(!outcome.has_repro());
        assert!(!verification.status.emitted_repro);
        assert!(!verification.status.verified_still_failing);
        assert!(verification.status.oracle_stable);
        assert!(!verification.required_evidence.required_source_roles_present);
        assert!(
            !verification
                .required_evidence
                .required_trace_fingerprint_present
        );
        assert_eq!(verification.retained_source_count, 0);
        assert_eq!(verification.retained_feature_flag_count, 0);
        assert!(!verification.budget_exhausted);
    }

    #[test]
    fn incident_replay_package_human_output_fails_closed_without_repro() {
        let package = synthetic_incident_replay_package();
        let oracle = IncidentReplayOracle {
            kind: IncidentOracleKind::Panic,
            expected_signal: "missing-required-source".to_string(),
            stable: true,
            required_source_roles: vec![IncidentReplaySourceRole::SupportBundle],
            required_trace_fingerprint: Some("missing-fingerprint".to_string()),
        };
        let config = IncidentReplayMinimizationConfig {
            step_budget: 8,
            shrink_feature_flags: true,
        };
        let outcome = minimize_incident_replay_package(&package, oracle.clone(), config);
        let verification = verify_incident_replay_package_repro(&oracle, &outcome);
        let report = MinimizeIncidentReplayPackageReport {
            schema_version: 1,
            input_kind: "incident_replay_package_json",
            minimized_surface: "replay_package_sources",
            package: "synthetic-incident-package.json".to_string(),
            package_id: package.package_id,
            result: PackageResult::NotReproduced,
            detail: None,
            recorded_failure_signature: None,
            replay: None,
            minimized_scenario: None,
            saved_to: None,
            sources: Vec::new(),
            missing_feature_flags: Vec::new(),
            command: String::new(),
            per_replay_step_cap: None,
            oracle,
            config,
            verification,
            outcome,
        };
        let output = format_incident_minimize_result(&report);

        assert!(output.contains("Emitted repro: no"));
        assert!(output.contains("Verified still failing: no"));
        assert!(output.contains("Required source roles present: no"));
        assert!(output.contains("Required trace fingerprint present: no"));
        assert!(output.contains("Retained source count: 0"));
        assert!(output.contains("Retained feature flag count: 0"));
        assert!(output.contains("Issues: "));
        assert!(!output.contains("Replay units:"));
    }

    #[test]
    fn minimize_input_detects_incident_replay_package_json() {
        let package = synthetic_incident_replay_package();
        let json = serde_json::to_string_pretty(&package).expect("package serializes");
        let parsed = parse_minimize_input(Path::new("synthetic.json"), &json)
            .expect("incident replay package parses");

        match parsed {
            MinimizeInput::IncidentReplayPackageJson(parsed_package) => {
                assert_eq!(parsed_package.package, package);
                assert_eq!(parsed_package.failure_signature, None);
            }
            MinimizeInput::ScenarioYaml(_) => panic!("expected incident replay package input"),
        }
    }
}
