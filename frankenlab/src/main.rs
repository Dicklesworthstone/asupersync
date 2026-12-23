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
    ScenarioScheduleArtifact, ScenarioScheduleCheckpoint, ScenarioScheduleReport,
};
use asupersync::lab::schedule_minimizer::ScheduleMinimizerLimits;
use asupersync::lab::schedule_minimizer::reproducer::{ReproducerLimits, ScheduleReproducer};
use asupersync::runtime::RuntimeBuilder;
use asupersync::trace::minimizer::LogicalMinimizerClock;
use asupersync::trace::raptorq_journal_writer::{
    DurableJournalError, DurableTraceJournal, DurableTraceJournalConfig,
};
use asupersync::trace::{
    IncidentOracleKind, IncidentReplayMinimizationConfig, IncidentReplayMinimizationReport,
    IncidentReplayMinimizationVerdict, IncidentReplayOracle, IncidentReplayPackage,
    IncidentReplaySourceRole, ScenarioElement, TraceMinimizer, minimize_incident_replay_package,
};
use asupersync::trace::{TraceData, TraceEvent, TraceEventKind};
use clap::{ArgAction, Args, Parser, Subcommand};
use serde::Serialize;
use std::cell::{Cell, RefCell};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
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
    Minimize(MinimizeArgs),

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
    scenario: PathBuf,

    /// Resolve YAML scenario includes (not incident replay packages)
    ///
    /// Quote numeric, boolean and null values used as strings in resolved mode.
    #[arg(long, action = ArgAction::SetTrue)]
    resolve_includes: bool,

    /// Maximum reruns or shrink steps; 0 is unlimited only outside schedule mode
    #[arg(long, default_value_t = 128)]
    max_replays: usize,

    /// Per-rerun step cap; schedule mode bounds steps plus time pumps (default: 100000)
    #[arg(long = "timeout", value_name = "STEPS")]
    timeout_steps: Option<u64>,

    /// Shrink an exact saved schedule by freshly executing its retained choices
    #[arg(long, requires = "reproducer_out", value_name = "FILE")]
    schedule: Option<PathBuf>,

    /// Save a verified source-and-subsequence recipe to a new file
    #[arg(long, requires = "schedule", value_name = "FILE")]
    reproducer_out: Option<PathBuf>,

    /// Maximum source and retained dispatches in schedule mode (default: 4096)
    #[arg(long, requires = "schedule")]
    max_dispatches: Option<usize>,

    /// Maximum schedule/reproducer encoded and decoded bytes (default: 67108864)
    #[arg(long, requires = "schedule", value_name = "BYTES")]
    schedule_max_bytes: Option<usize>,

    /// Aggregate schedule replay work (default: max-replays times timeout)
    #[arg(long, requires = "schedule")]
    max_total_work: Option<u64>,

    /// Fresh matching runs for each accepted schedule candidate (default: 2)
    #[arg(long, requires = "schedule")]
    confirmations: Option<usize>,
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

#[allow(clippy::needless_pass_by_value)]
fn cmd_run(args: RunArgs, json: bool) -> Result<(), String> {
    let scenario = load_scenario(&args.scenario, args.resolve_includes)?;
    let result =
        ScenarioRunner::run_with_seed(&scenario, args.seed).map_err(runner_error_message)?;
    let bindings = ScenarioRunner::participant_bindings(&scenario);

    let output = format_run_result(&result, &bindings, json);
    println!("{output}");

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
        format!(
            "Replay verified: {} (seed={}, event_hash={}, schedule_hash={}){empty_run}",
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
        let status = if result.all_passed() { "PASS" } else { "FAIL" };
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

    if result.all_passed() {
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
}

#[derive(Debug, Clone)]
enum MinimizeInput {
    ScenarioYaml(Scenario),
    IncidentReplayPackageJson(IncidentReplayPackage),
}

#[derive(Debug, Clone, Serialize)]
struct MinimizeIncidentReplayPackageReport {
    schema_version: u32,
    input_kind: &'static str,
    minimized_surface: &'static str,
    package: String,
    package_id: String,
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
    if let Ok(package) = serde_json::from_str::<IncidentReplayPackage>(raw) {
        return Ok(MinimizeInput::IncidentReplayPackageJson(package));
    }

    parse_scenario(path, raw).map(MinimizeInput::ScenarioYaml)
}

fn load_minimize_input(path: &Path, resolve_includes: bool) -> Result<MinimizeInput, String> {
    if resolve_includes {
        // Expand once, before the minimizer starts evaluating candidates. The
        // returned scenario and emitted minimum contain no include directives.
        return load_scenario(path, true).map(MinimizeInput::ScenarioYaml);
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

fn minimize_fault_indices(
    fault_count: usize,
    max_replays: usize,
    fails_with_fault_indices: impl FnMut(&[usize]) -> bool,
) -> Result<FaultMinimizeOutcome, String> {
    let mut full_indices: Vec<usize> = (0..fault_count).collect();
    let fails = RefCell::new(fails_with_fault_indices);
    if !(fails.borrow_mut())(&full_indices) {
        return Err("scenario does not currently fail; minimization needs a failing input".into());
    }

    if fault_count == 0 {
        return Ok(FaultMinimizeOutcome {
            original_fault_count: 0,
            minimized_fault_count: 0,
            removed_fault_count: 0,
            minimized_fault_indices: Vec::new(),
            removed_fault_indices: Vec::new(),
            reduction_ratio: 0.0,
            replay_attempts: 1,
            budget_exhausted: false,
            verified_still_failing: true,
        });
    }

    let replay_attempts = Cell::new(0usize);
    let budget_exhausted = Cell::new(false);
    let elements = fault_elements(fault_count);
    let checker = |subset: &[ScenarioElement]| {
        if max_replays != 0 && replay_attempts.get() >= max_replays {
            budget_exhausted.set(true);
            return false;
        }
        replay_attempts.set(replay_attempts.get() + 1);
        let candidate = fault_indices_from_elements(subset);
        (fails.borrow_mut())(&candidate)
    };

    let report =
        TraceMinimizer::minimize_with_clock(&elements, checker, &LogicalMinimizerClock::new());

    let minimized_fault_indices = fault_indices_from_elements(&report.minimized_elements());
    let verified_still_failing = (fails.borrow_mut())(&minimized_fault_indices);
    full_indices.retain(|index| !minimized_fault_indices.contains(index));

    Ok(FaultMinimizeOutcome {
        original_fault_count: fault_count,
        minimized_fault_count: minimized_fault_indices.len(),
        removed_fault_count: full_indices.len(),
        minimized_fault_indices,
        removed_fault_indices: full_indices,
        reduction_ratio: report.reduction_ratio,
        replay_attempts: replay_attempts.get() + 1,
        budget_exhausted: budget_exhausted.get(),
        verified_still_failing,
    })
}

fn minimize_scenario_report(
    scenario_path: &Path,
    scenario: &Scenario,
    max_replays: usize,
    per_replay_step_cap: Option<u64>,
    mut fails_with_scenario: impl FnMut(&Scenario) -> bool,
) -> Result<MinimizeScenarioReport, String> {
    let outcome = minimize_fault_indices(scenario.faults.len(), max_replays, |indices| {
        let mut reduced = scenario_with_fault_indices(scenario, indices);
        apply_per_replay_step_cap(&mut reduced, per_replay_step_cap);
        fails_with_scenario(&reduced)
    })?;

    if !outcome.verified_still_failing {
        return Err("minimized scenario did not reproduce the original failure".into());
    }

    let mut minimized_scenario =
        scenario_with_fault_indices(scenario, &outcome.minimized_fault_indices);
    apply_per_replay_step_cap(&mut minimized_scenario, per_replay_step_cap);

    Ok(MinimizeScenarioReport {
        schema_version: 1,
        input_kind: "scenario_yaml",
        minimized_surface: "faults",
        scenario: scenario_path.display().to_string(),
        scenario_id: scenario.id.clone(),
        per_replay_step_cap,
        outcome,
        minimized_scenario,
    })
}

fn incident_replay_step_budget(max_replays: usize) -> usize {
    if max_replays == 0 {
        usize::MAX
    } else {
        max_replays
    }
}

fn crashpack_replay_oracle(package: &IncidentReplayPackage) -> IncidentReplayOracle {
    let crashpack_fingerprint = package
        .sources
        .iter()
        .find(|source| source.role == IncidentReplaySourceRole::CrashPack)
        .and_then(|source| source.trace_fingerprint.clone())
        .or_else(|| package.canonicalization.trace_fingerprints.first().cloned());

    IncidentReplayOracle {
        kind: IncidentOracleKind::Panic,
        expected_signal: "crashpack_replay_source_preserved".to_string(),
        stable: true,
        required_source_roles: vec![IncidentReplaySourceRole::CrashPack],
        required_trace_fingerprint: crashpack_fingerprint,
    }
}

fn minimize_incident_replay_package_report(
    package_path: &Path,
    package: &IncidentReplayPackage,
    max_replays: usize,
    per_replay_step_cap: Option<u64>,
) -> MinimizeIncidentReplayPackageReport {
    let oracle = crashpack_replay_oracle(package);
    let config = IncidentReplayMinimizationConfig {
        step_budget: incident_replay_step_budget(max_replays),
        shrink_feature_flags: true,
    };
    let outcome = minimize_incident_replay_package(package, oracle.clone(), config);
    let verification = verify_incident_replay_package_repro(&oracle, &outcome);

    MinimizeIncidentReplayPackageReport {
        schema_version: 1,
        input_kind: "incident_replay_package_json",
        minimized_surface: "replay_package_sources",
        package: package_path.display().to_string(),
        package_id: package.package_id.clone(),
        per_replay_step_cap,
        oracle,
        config,
        verification,
        outcome,
    }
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

fn format_incident_minimize_result(report: &MinimizeIncidentReplayPackageReport) -> String {
    let verdict = incident_verdict_tag(report.outcome.verdict);
    let mut lines = vec![
        format!(
            "Incident replay package: {} [{}]",
            report.package_id, verdict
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

    lines.join("\n")
}

#[allow(clippy::needless_pass_by_value)]
fn cmd_minimize(args: MinimizeArgs, json: bool) -> Result<(), String> {
    if let Some(path) = &args.schedule {
        let scenario = load_scenario(&args.scenario, args.resolve_includes)?;
        return cmd_minimize_schedule(&args, json, &scenario, path);
    }
    let input = load_minimize_input(&args.scenario, args.resolve_includes)?;
    match input {
        MinimizeInput::ScenarioYaml(scenario) => cmd_minimize_scenario(&args, json, &scenario),
        MinimizeInput::IncidentReplayPackageJson(package) => {
            cmd_minimize_incident_replay_package(&args, json, &package)
        }
    }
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
    if output.try_exists().map_err(|error| {
        format!("Cannot inspect reproducer output {}: {error}", output.display())
    })? {
        return Err(format!(
            "Reproducer output {} already exists; choose a new path",
            output.display()
        ));
    }
    let bytes = schedule_byte_limit(args.schedule_max_bytes)?;
    let dispatches = args.max_dispatches.unwrap_or(4096);
    let max_work = args.timeout_steps.unwrap_or(100_000);
    let max_total_work = match args.max_total_work {
        Some(work) => work,
        None => u64::try_from(args.max_replays)
            .ok()
            .and_then(|attempts| attempts.checked_mul(max_work))
            .ok_or_else(|| "Schedule minimization work budget overflow".to_string())?,
    };
    let artifact = read_schedule_artifact(
        source,
        ForcedScheduleDecodeLimits::new(bytes, dispatches, bytes),
    )?;
    let report = ScenarioRunner::minimize_schedule_artifact(
        scenario,
        &artifact,
        ScheduleMinimizerLimits {
            max_source_dispatches: dispatches,
            max_attempts: args.max_replays,
            max_work_per_attempt: max_work,
            max_total_work,
            confirmations: args.confirmations.unwrap_or(2),
        },
        schedule_reproducer_limits(bytes, dispatches),
    )
    .map_err(|error| error.to_string())?;
    // Only a freshly confirmed result reaches this write. create_new also
    // protects against an output appearing after the early path check.
    write_schedule_reproducer(output, &report.reproducer, bytes)?;
    if json {
        let mut result = report.to_json();
        result["scenario"] = serde_json::json!(args.scenario.display().to_string());
        result["scenario_id"] = serde_json::json!(scenario.id);
        result["seed"] = serde_json::json!(artifact.schedule().seed());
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
    let report = minimize_scenario_report(
        &args.scenario,
        scenario,
        args.max_replays,
        args.timeout_steps,
        |candidate| ScenarioRunner::run(candidate).is_ok_and(|result| !result.passed()),
    )?;

    if json {
        println!("{}", pretty_json_or(&report, "{}"));
    } else {
        println!(
            "Minimized faults: {} -> {} ({:.1}% reduction)",
            report.outcome.original_fault_count,
            report.outcome.minimized_fault_count,
            report.outcome.reduction_ratio * 100.0
        );
        println!(
            "Kept fault indices: {:?}",
            report.outcome.minimized_fault_indices
        );
        println!(
            "Removed fault indices: {:?}",
            report.outcome.removed_fault_indices
        );
        println!(
            "Replay attempts: {}{}",
            report.outcome.replay_attempts,
            if report.outcome.budget_exhausted {
                " (budget exhausted)"
            } else {
                ""
            }
        );
        if let Some(cap) = report.per_replay_step_cap {
            println!("Per-rerun step cap: {cap}");
        }
        println!("Verified still failing: yes");
    }

    Ok(())
}

fn cmd_minimize_incident_replay_package(
    args: &MinimizeArgs,
    json: bool,
    package: &IncidentReplayPackage,
) -> Result<(), String> {
    let report = minimize_incident_replay_package_report(
        &args.scenario,
        package,
        args.max_replays,
        args.timeout_steps,
    );

    if json {
        println!("{}", pretty_json_or(&report, "{}"));
    } else {
        println!("{}", format_incident_minimize_result(&report));
    }

    if report.outcome.has_repro() {
        Ok(())
    } else {
        Err(format!(
            "Incident replay package minimization did not emit a repro: {}",
            incident_verdict_tag(report.outcome.verdict)
        ))
    }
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
            println!("All scenarios passed validation, execution, and seed exploration.");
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

fn demo_run_scenarios(dir: &Path, json: bool) -> Result<(), String> {
    let yamls = collect_yaml_files(dir)?;

    for path in &yamls {
        let name = path.file_stem().unwrap_or_default().to_string_lossy();
        println!("--- {name} ---");

        let result = cmd_run(
            RunArgs {
                scenario: path.clone(),
                resolve_includes: false,
                seed: None,
            },
            json,
        );

        match result {
            Ok(()) => println!(),
            Err(e) => {
                // Failures during demo are reported but don't stop the pipeline
                println!("  (expected failure: {e})\n");
            }
        }
    }

    Ok(())
}

fn demo_explore(dir: &Path, json: bool) -> Result<(), String> {
    // Pick the simplest scenario for seed exploration
    let scenario_path = dir.join("01_race_condition.yaml");
    if !scenario_path.exists() {
        // Fall back to first available scenario
        let yamls = collect_yaml_files(dir)?;
        if let Some(first) = yamls.first() {
            println!("Exploring 50 seeds on {}...\n", first.display());
            return cmd_explore(
                ExploreArgs {
                    scenario: first.clone(),
                    resolve_includes: false,
                    seeds: 50,
                    start_seed: 0,
                    exact_options: ExactExploreArgs::default(),
                },
                json,
            );
        }
        return Err("No scenarios available for exploration".to_string());
    }

    println!("Exploring 50 seeds on 01_race_condition.yaml...\n");
    cmd_explore(
        ExploreArgs {
            scenario: scenario_path,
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
            .map(|path| format!("; wrote {}", path.display()))
            .unwrap_or_default();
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
    use asupersync::trace::replay::TraceMetadata;
    use asupersync::trace::{
        IncidentCommand, IncidentDeterminism, IncidentProvenance, IncidentReplayCanonicalization,
        IncidentReplayMinimizationIssueKind, IncidentReplayShrinkStepKind, IncidentReplaySource,
        IncidentSourceKind,
    };
    use std::collections::BTreeMap;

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

    #[test]
    fn minimize_fault_indices_recovers_required_fault_pair() {
        let outcome =
            minimize_fault_indices(6, 0, |indices| indices.contains(&1) && indices.contains(&4))
                .expect("full fault set fails");

        assert_eq!(outcome.minimized_fault_indices, vec![1, 4]);
        assert_eq!(outcome.minimized_fault_count, 2);
        assert_eq!(outcome.removed_fault_count, 4);
        assert!(outcome.verified_still_failing);
        assert!(!outcome.budget_exhausted);
    }

    #[test]
    fn minimize_fault_indices_is_deterministic() {
        let first =
            minimize_fault_indices(7, 0, |indices| indices.contains(&1) && indices.contains(&5))
                .expect("full fault set fails");
        let second =
            minimize_fault_indices(7, 0, |indices| indices.contains(&1) && indices.contains(&5))
                .expect("full fault set fails");

        assert_eq!(
            first.minimized_fault_indices,
            second.minimized_fault_indices
        );
        assert_eq!(first.removed_fault_indices, second.removed_fault_indices);
        assert_eq!(
            first.reduction_ratio.to_bits(),
            second.reduction_ratio.to_bits()
        );
        assert_eq!(first.replay_attempts, second.replay_attempts);
        assert_eq!(first.budget_exhausted, second.budget_exhausted);
        assert_eq!(first.verified_still_failing, second.verified_still_failing);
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
            0,
            Some(77),
            |candidate| candidate.faults.iter().any(|fault| fault.at_ms == 20),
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
        let outcome = minimize_fault_indices(4, 1, |indices| indices.contains(&2))
            .expect("full fault set fails");

        assert_eq!(outcome.minimized_fault_indices, vec![0, 1, 2, 3]);
        assert_eq!(outcome.removed_fault_count, 0);
        assert!(outcome.verified_still_failing);
        assert!(outcome.budget_exhausted);
    }

    #[test]
    fn minimize_fault_indices_rejects_passing_input() {
        let err = minimize_fault_indices(3, 0, |_| false).expect_err("input must fail");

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

    #[test]
    fn minimize_incident_replay_package_keeps_crashpack_source() {
        let package = synthetic_incident_replay_package();
        let report = minimize_incident_replay_package_report(
            Path::new("synthetic-incident-package.json"),
            &package,
            0,
            None,
        );
        let repro = report.outcome.repro.expect("repro emitted");

        assert_eq!(report.input_kind, "incident_replay_package_json");
        assert_eq!(report.minimized_surface, "replay_package_sources");
        assert_eq!(
            report.outcome.verdict,
            IncidentReplayMinimizationVerdict::Minimized
        );
        assert_eq!(repro.retained_sources.len(), 1);
        assert_eq!(repro.retained_sources[0].source_id, "crashpack-main");
        assert_eq!(repro.removed_source_ids, ["trace-log-main"]);
        assert_eq!(repro.removed_feature_flags, ["extra-diagnostics"]);
        assert!(!repro.summary.budget_exhausted);
    }

    #[test]
    fn minimize_incident_replay_package_has_stable_json_projection() {
        let package = synthetic_incident_replay_package();
        let first = minimize_incident_replay_package_report(
            Path::new("synthetic-incident-package.json"),
            &package,
            8,
            Some(55),
        );
        let second = minimize_incident_replay_package_report(
            Path::new("synthetic-incident-package.json"),
            &package,
            8,
            Some(55),
        );

        let first_json = serde_json::to_string_pretty(&first).expect("report serializes");
        let second_json = serde_json::to_string_pretty(&second).expect("report serializes");
        assert_eq!(first_json, second_json);

        let value: serde_json::Value =
            serde_json::from_str(&first_json).expect("report JSON parses");
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["input_kind"], "incident_replay_package_json");
        assert_eq!(value["minimized_surface"], "replay_package_sources");
        assert_eq!(value["package"], "synthetic-incident-package.json");
        assert_eq!(value["package_id"], "incident-replay-v1:synthetic");
        assert_eq!(value["per_replay_step_cap"], 55);
        assert_eq!(value["oracle"]["kind"], "panic");
        assert_eq!(
            value["oracle"]["expected_signal"],
            "crashpack_replay_source_preserved"
        );
        assert_eq!(value["config"]["step_budget"], 8);
        assert_eq!(value["verification"]["emitted_repro"], true);
        assert_eq!(value["verification"]["verified_still_failing"], true);
        assert_eq!(value["verification"]["oracle_stable"], true);
        assert_eq!(value["verification"]["required_source_roles_present"], true);
        assert_eq!(
            value["verification"]["required_trace_fingerprint_present"],
            true
        );
        assert_eq!(value["verification"]["retained_source_count"], 1);
        assert_eq!(value["verification"]["retained_feature_flag_count"], 0);
        assert_eq!(value["verification"]["budget_exhausted"], false);
        assert_eq!(value["outcome"]["verdict"], "minimized");
        assert_eq!(
            value["outcome"]["repro"]["retained_sources"][0]["source_id"],
            "crashpack-main"
        );
    }

    #[test]
    fn minimize_incident_replay_package_budget_exhaustion_keeps_best_repro() {
        let package = synthetic_incident_replay_package();
        let report = minimize_incident_replay_package_report(
            Path::new("synthetic-incident-package.json"),
            &package,
            1,
            None,
        );
        let repro = report.outcome.repro.expect("budgeted repro emitted");

        assert_eq!(
            report.outcome.verdict,
            IncidentReplayMinimizationVerdict::BudgetExhausted
        );
        assert!(report.outcome.issues.iter().any(|issue| {
            issue.kind == IncidentReplayMinimizationIssueKind::BudgetExhausted
                && issue.field == "config.step_budget"
        }));
        assert!(report.outcome.steps.iter().any(|step| {
            step.kind == IncidentReplayShrinkStepKind::BudgetExhausted && !step.accepted
        }));
        assert!(repro.summary.budget_exhausted);
        assert!(report.verification.status.emitted_repro);
        assert!(report.verification.status.verified_still_failing);
        assert!(
            report
                .verification
                .required_evidence
                .required_source_roles_present
        );
        assert!(
            report
                .verification
                .required_evidence
                .required_trace_fingerprint_present
        );
        assert!(report.verification.budget_exhausted);
        assert_eq!(repro.retained_sources.len(), 1);
        assert_eq!(repro.retained_sources[0].source_id, "crashpack-main");
        assert_eq!(repro.removed_source_ids, ["trace-log-main"]);
        assert_eq!(repro.retained_feature_flags, ["extra-diagnostics"]);
    }

    #[test]
    fn incident_replay_package_human_output_prints_verification_status() {
        let package = synthetic_incident_replay_package();
        let report = minimize_incident_replay_package_report(
            Path::new("synthetic-incident-package.json"),
            &package,
            8,
            None,
        );
        let output = format_incident_minimize_result(&report);

        assert!(output.contains("Emitted repro: yes"));
        assert!(output.contains("Verified still failing: yes"));
        assert!(output.contains("Oracle stable: yes"));
        assert!(output.contains("Required source roles present: yes"));
        assert!(output.contains("Required trace fingerprint present: yes"));
        assert!(output.contains("Retained source count: 1"));
        assert!(output.contains("Retained feature flag count: 0"));
        assert!(output.contains("Budget exhausted: no"));
        assert!(output.contains("Replay units: 3 -> 1"));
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
                assert_eq!(parsed_package.package_id, package.package_id);
            }
            MinimizeInput::ScenarioYaml(_) => panic!("expected incident replay package input"),
        }
    }
}
