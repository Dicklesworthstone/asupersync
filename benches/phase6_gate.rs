//! Shared Phase 6 p50 baseline gate for criterion bench binaries
//! (br-asupersync-sched-hot-path-perf-bt4y5f.1).
//!
//! `artifacts/baseline.json` is the single tracked-row registry for every
//! Phase 6 gated bench target. Each bench binary owns a disjoint operation
//! prefix (`methodology/` for `methodology_baselines`, `sched/<group>/` for
//! the scheduler hot-path benches) and compares ONLY its own rows, so one
//! registry file can hold rows produced by several bench binaries without any
//! binary failing on estimates it did not measure. Rows are compared against
//! the criterion output of the run that just finished in this process, so the
//! gate result and the measurement come from the same remote environment.
//!
//! Semantics follow the original embedded `methodology_baselines` gate:
//! `ASUPERSYNC_PHASE6_BASELINE` names the tracked registry (gate is a
//! no-op when unset), `ASUPERSYNC_PHASE6_MAX_REGRESSION_PCT` must be exactly
//! `5`, and a tracked row fails only when its measured p50 exceeds
//! `max(p50 * 1.05, ci95_upper * 1.02, p50 + 0.6ns)`
//! (br-asupersync-87h3es). The extra terms exist because same-host ambient
//! noise (co-tenancy, frequency/power states, alignment) exceeds 5% on
//! few-ns rows — a 0.5ns absolute shift reads as +100% on a 0.5ns row —
//! and four same-host runs produced four disjoint failing sets under the
//! pure relative gate, including a red clean-HEAD control. Recorded CIs
//! encode the recording run's own volatility, so a candidate inside that
//! envelope is measurement noise; the absolute floor covers the sub-ns
//! class whose quick-mode CIs can collapse to `[p50, p50]` and encode no
//! volatility. Rows without a recorded `ci95_upper_ns` keep the other two
//! terms; rows with a malformed one fail closed. A prefix that matches
//! zero rows is an error, not a pass: a gated binary whose rows vanished
//! from the registry must fail closed, never silently skip.
//!
//! Every compared row prints one line, `[PHASE6] compared {json}`, with both
//! medians, their intervals and the limit that decided. A row above its limit
//! is a suspicion: the recorded numbers are months old, and so are the machine
//! and the compiler behind them. `scripts/run_sched_perf_e2e.sh` runs the
//! recorded commit and the current one in turn on the same worker, and only
//! that comparison makes the weekly lane red (br-asupersync-bi2462.243).

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

const PHASE6_BASELINE_ENV: &str = "ASUPERSYNC_PHASE6_BASELINE";
const PHASE6_THRESHOLD_ENV: &str = "ASUPERSYNC_PHASE6_MAX_REGRESSION_PCT";
const PHASE6_MAX_REGRESSION_PCT: f64 = 5.0;
/// Headroom multiplier applied to a row's recorded `ci95_upper_ns`
/// (br-asupersync-87h3es). The recorded CI bounds the *median estimate* of
/// the recording run; a fresh run's median estimate carries its own
/// estimation error on top, so a candidate a hair above the recorded upper
/// bound is still indistinguishable from noise. 2% keeps that allowance far
/// below the 5% relative threshold it complements.
const PHASE6_CI95_HEADROOM: f64 = 1.02;
/// Absolute noise floor in nanoseconds (br-asupersync-87h3es). Ambient
/// same-host effects (co-tenancy, frequency/power states, code alignment)
/// shift few-ns rows by ~0.5ns between runs regardless of the code under
/// test: the four-run dossier recorded +0.51ns on a 0.47ns row and +0.47ns
/// on a 1.42ns row from clean baselines, and a red clean-HEAD control. A
/// sub-floor delta can also be +100% relative, so the relative and ci95
/// checks alone misfire on this class; deltas at or below the floor are
/// never regressions. 0.6ns clears the observed ambient band while a
/// genuine ~1ns+ slowdown still fails.
const PHASE6_ABSOLUTE_NOISE_FLOOR_NS: f64 = 0.6;
/// For the rehearsal: a slowdown in percent that the gate has to find
/// (br-asupersync-bi2462.243). It lowers the recorded numbers of one row in
/// memory until this run is slower than they say by that much. The row is then
/// above its limit, or the gate refuses, so no run with it ends green.
const PHASE6_PLANT_ENV: &str = "ASUPERSYNC_PHASE6_PLANT_PCT";

#[derive(Deserialize)]
struct TrackedBaseline {
    schema_version: String,
    baselines: Vec<TrackedBaselineRow>,
}

#[derive(Deserialize)]
struct TrackedBaselineRow {
    operation: String,
    p50_ns: f64,
    /// The commit that was measured for this row.
    #[serde(default)]
    git_sha: Option<String>,
    #[serde(default)]
    ci95_lower_ns: Option<f64>,
    /// Upper bound of the 95% confidence interval recorded with this row.
    /// When present, the gate fails only above
    /// `max(p50_ns * 1.05, ci95_upper_ns * PHASE6_CI95_HEADROOM)` — the
    /// recorded CI is the row's own measured volatility, so a candidate
    /// inside it is noise by the recording run's own evidence
    /// (br-asupersync-87h3es). Absent on legacy rows, which keep the pure
    /// relative gate.
    #[serde(default)]
    ci95_upper_ns: Option<f64>,
    /// Host-class tag of the run that recorded this row (`host:<hostname>`).
    /// The RCH fleet is heterogeneous (OVH dedicated vs Contabo VPS classes
    /// differ 30-70% on single-thread micro-cycles), so a 5% gate is only
    /// meaningful like-to-like: tagged rows are compared ONLY when this
    /// process is executing on the same host class, and are loudly skipped
    /// otherwise. Untagged rows (the legacy
    /// `methodology/` set) compare unconditionally, preserving the original
    /// gate behavior until they are re-recorded with tags
    /// (br-asupersync-pjivey).
    ///
    /// An operation may carry a FAMILY of rows, one per recorded host
    /// class (br-asupersync-zqs4bo): whichever host the fleet lands the
    /// run on compares against its own row and skips its siblings. Do
    /// not mix an untagged row into a tagged family for the same
    /// operation — the untagged row compares everywhere, double-gating
    /// the recorded hosts.
    #[serde(default)]
    environment: Option<String>,
}

#[derive(Deserialize)]
struct CriterionEstimates {
    median: CriterionPointEstimate,
}

#[derive(Deserialize)]
struct CriterionPointEstimate {
    point_estimate: f64,
    #[serde(default)]
    confidence_interval: Option<CriterionInterval>,
}

#[derive(Deserialize)]
struct CriterionInterval {
    lower_bound: f64,
    upper_bound: f64,
}

/// What the gate prints about a row that it compared.
#[derive(Serialize)]
struct ComparedRow<'a> {
    operation: &'a str,
    environment: Option<&'a str>,
    git_sha: Option<&'a str>,
    recorded_p50_ns: f64,
    recorded_ci95_ns: [Option<f64>; 2],
    p50_ns: f64,
    ci95_ns: Option<[f64; 2]>,
    limit_ns: f64,
    /// How far the limit lies above the recorded p50.
    allowance_pct: f64,
    delta_pct: f64,
    above: bool,
    /// The recorded numbers are lowered ones, see [`PHASE6_PLANT_ENV`].
    planted: bool,
}

fn criterion_home() -> PathBuf {
    env::var_os("CRITERION_HOME").map_or_else(
        || {
            env::var_os("CARGO_TARGET_DIR").map_or_else(
                || PathBuf::from("target/criterion"),
                |target| PathBuf::from(target).join("criterion"),
            )
        },
        PathBuf::from,
    )
}

static MEASUREMENT_DIRECTORY: OnceLock<Result<PathBuf, String>> = OnceLock::new();

/// Configures gated measurements in a new, retained directory for this process.
/// Ungated Criterion runs retain their normal output and saved-baseline behavior.
pub fn phase6_criterion() -> criterion::Criterion {
    let criterion = criterion::Criterion::default();
    if env::var_os(PHASE6_BASELINE_ENV).is_none() {
        return criterion;
    }
    MEASUREMENT_DIRECTORY.get_or_init(|| {
        let root = criterion_home();
        fs::create_dir_all(&root)
            .map_err(|error| format!("cannot create Criterion root {}: {error}", root.display()))?;
        let directory = tempfile::Builder::new()
            .prefix("phase6-run-")
            .tempdir_in(&root)
            .map_err(|error| format!("cannot create fresh Phase 6 measurement directory: {error}"))?
            .keep();
        eprintln!("[PHASE6] measurement directory: {}", directory.display());
        Ok(directory)
    });
    let directory = current_measurement_directory().unwrap_or_else(|error| {
        eprintln!("[PHASE6] baseline gate failed: {error}");
        std::process::exit(2);
    });
    criterion.output_directory(directory)
}

pub fn current_measurement_directory() -> Result<&'static Path, String> {
    match MEASUREMENT_DIRECTORY.get() {
        Some(Ok(directory)) => Ok(directory.as_path()),
        Some(Err(error)) => Err(error.clone()),
        None => {
            Err("Phase 6 measurement directory was not initialized before Criterion".to_string())
        }
    }
}

/// Where Criterion puts the estimates of a registry id: the one mapping from an
/// id to a path. The way back is `full_id` in the `benchmark.json` beside them.
pub fn criterion_directory(operation: &str) -> Result<PathBuf, String> {
    if operation.matches('/').count() < 2 {
        return Err(format!(
            "tracked Phase 6 operation {operation:?} must contain a group and benchmark name"
        ));
    }
    // Criterion makes the group id filename-safe as one component. Gated
    // operations use a slash-bearing group id (`methodology/<group>` or
    // `sched/<group>`) followed by the function and optional value components,
    // so only the first slash becomes an underscore on disk.
    Ok(PathBuf::from(operation.replacen('/', "_", 1)))
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path, label: &str) -> Result<T, String> {
    let bytes = fs::read(path)
        .map_err(|error| format!("cannot read {label} {}: {error}", path.display()))?;
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("cannot parse {label} {}: {error}", path.display()))
}

/// The host-class tag of THIS process: `host:<hostname>`. The gate runs
/// inside the bench process on the executing worker, so the hostname is the
/// ground truth for like-to-like comparison — no operator input, no worker
/// lottery ambiguity.
fn current_environment() -> Result<String, String> {
    let output = std::process::Command::new("hostname")
        .output()
        .map_err(|error| format!("cannot resolve hostname for environment matching: {error}"))?;
    if !output.status.success() {
        return Err("hostname exited non-zero; cannot match tagged baseline rows".to_string());
    }
    let name = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if name.is_empty() {
        return Err(
            "hostname returned empty output; cannot match tagged baseline rows".to_string(),
        );
    }
    Ok(format!("host:{name}"))
}

/// Computes the fail limit for one tracked row (br-asupersync-87h3es): a
/// measured p50 fails the gate only above
/// `max(p50 * 1.05, ci95_upper * PHASE6_CI95_HEADROOM, p50 + 0.6ns)`.
///
/// The three terms cover distinct noise classes: the relative threshold is
/// the actual regression policy; the recorded ci95 envelope covers rows
/// whose recording run measured wide volatility; the absolute floor covers
/// few-ns rows where ambient host effects move the measurement by ~0.5ns
/// even when the recording run's CI happened to be tight (a quick-mode CI
/// can collapse to `[p50, p50]` and encode no volatility at all).
///
/// A malformed `ci95_upper_ns` (non-finite, or below the recorded p50 —
/// which would silently *narrow* the gate) is an error, never a fallback:
/// a corrupted registry row must fail closed.
fn row_limit_ns(operation: &str, p50_ns: f64, ci95_upper_ns: Option<f64>) -> Result<f64, String> {
    let relative_limit_ns = p50_ns * (1.0 + PHASE6_MAX_REGRESSION_PCT / 100.0);
    let floor_limit_ns = p50_ns + PHASE6_ABSOLUTE_NOISE_FLOOR_NS;
    let base_limit_ns = relative_limit_ns.max(floor_limit_ns);
    match ci95_upper_ns {
        None => Ok(base_limit_ns),
        Some(upper) => {
            if !upper.is_finite() || upper < p50_ns {
                return Err(format!(
                    "tracked Phase 6 baseline operation {operation:?} has invalid ci95_upper_ns \
                     ({upper}; must be finite and >= p50_ns)"
                ));
            }
            Ok(base_limit_ns.max(upper * PHASE6_CI95_HEADROOM))
        }
    }
}

fn planted_slowdown_pct() -> Result<Option<f64>, String> {
    let Ok(text) = env::var(PHASE6_PLANT_ENV) else {
        return Ok(None);
    };
    match text.parse::<f64>() {
        Ok(pct) if pct.is_finite() && pct > 0.0 => Ok(Some(pct)),
        _ => Err(format!(
            "{PHASE6_PLANT_ENV} must be a percentage above 0, got {text:?}"
        )),
    }
}

/// Runs the Phase 6 p50 gate over the tracked rows owned by `prefix`.
///
/// Criterion must be configured with [`phase6_criterion`]. Only estimates in
/// this process's fresh directory count; retained output from earlier runs
/// cannot stand in for benchmarks omitted by a filter or a list-only run.
///
/// Returns `Ok(())` when the gate env var is unset (gate not requested) or
/// when every owned row is within the regression threshold.
pub fn run_phase6_p50_gate(prefix: &str) -> Result<(), String> {
    let Some(baseline_path) = env::var_os(PHASE6_BASELINE_ENV) else {
        return Ok(());
    };

    let threshold = env::var(PHASE6_THRESHOLD_ENV)
        .map_err(|_| format!("{PHASE6_THRESHOLD_ENV} must be set to 5"))?
        .parse::<f64>()
        .map_err(|error| format!("{PHASE6_THRESHOLD_ENV} must be numeric: {error}"))?;
    if threshold.to_bits() != PHASE6_MAX_REGRESSION_PCT.to_bits() {
        return Err(format!(
            "{PHASE6_THRESHOLD_ENV} must be exactly {PHASE6_MAX_REGRESSION_PCT}, got {threshold}"
        ));
    }

    let plant_pct = planted_slowdown_pct()?;
    let baseline_path = PathBuf::from(baseline_path);
    let baseline: TrackedBaseline = read_json(&baseline_path, "tracked Phase 6 baseline")?;
    if baseline.schema_version != "1.0.0" {
        return Err(format!(
            "tracked Phase 6 baseline schema must be 1.0.0, got {:?}",
            baseline.schema_version
        ));
    }
    if baseline.baselines.is_empty() {
        return Err("tracked Phase 6 baseline contains no rows".to_string());
    }

    let criterion_home = current_measurement_directory()?;
    let mut operations = BTreeSet::new();
    let mut owned_rows = 0usize;
    let mut compared_rows = 0usize;
    let mut skipped_environments = BTreeSet::new();
    let mut current_env: Option<String> = None;
    let mut regressions = Vec::new();
    let mut planted = false;

    for row in &baseline.baselines {
        if row.operation.is_empty() {
            return Err("tracked Phase 6 baseline contains an empty operation".to_string());
        }
        // Multi-host baseline families (br-asupersync-zqs4bo): the same
        // operation may carry one row per recorded host class — the
        // environment matching below compares only the landing host's
        // row and loudly skips the others — so row identity is
        // (operation, environment), not operation alone. Two rows for
        // the same operation on the SAME host class are still an
        // authoring error and fail closed.
        if !operations.insert((row.operation.as_str(), row.environment.as_deref())) {
            return Err(format!(
                "tracked Phase 6 baseline contains duplicate operation {:?} for environment {:?}",
                row.operation, row.environment
            ));
        }
        if !row.operation.starts_with(prefix) {
            continue;
        }
        owned_rows += 1;
        if let Some(tag) = &row.environment {
            let current = match &current_env {
                Some(current) => current,
                None => {
                    current_env = Some(current_environment()?);
                    current_env.as_ref().expect("environment just resolved")
                }
            };
            if tag != current {
                println!(
                    "[PHASE6] row {:?} skipped: recorded on {tag}, this run is {current} \
                     (like-to-like only; see docs/perf_runbook.md)",
                    row.operation
                );
                skipped_environments.insert(tag.clone());
                continue;
            }
        }
        compared_rows += 1;
        if !row.p50_ns.is_finite() || row.p50_ns <= 0.0 {
            return Err(format!(
                "tracked Phase 6 baseline operation {:?} has invalid p50_ns",
                row.operation
            ));
        }

        let estimates_path = criterion_home
            .join(criterion_directory(&row.operation)?)
            .join("new/estimates.json");
        let estimates: CriterionEstimates =
            read_json(&estimates_path, "Phase 6 Criterion estimates")?;
        let candidate_p50_ns = estimates.median.point_estimate;
        if !candidate_p50_ns.is_finite() || candidate_p50_ns <= 0.0 {
            return Err(format!(
                "Phase 6 candidate operation {:?} has invalid median.point_estimate",
                row.operation
            ));
        }

        let mut recorded_p50_ns = row.p50_ns;
        let mut recorded_ci95_ns = [row.ci95_lower_ns, row.ci95_upper_ns];
        let mut limit_ns = row_limit_ns(&row.operation, recorded_p50_ns, recorded_ci95_ns[1])?;
        let mut planted_here = false;
        if let Some(pct) = plant_pct
            && !planted
        {
            // The first row whose own allowance is smaller than the slowdown.
            let p50_ns = candidate_p50_ns / (1.0 + pct / 100.0);
            let scale = p50_ns / row.p50_ns;
            let lower = row.ci95_lower_ns.map(|bound| bound * scale);
            let upper = row.ci95_upper_ns.map(|bound| (bound * scale).max(p50_ns));
            let planted_limit_ns = row_limit_ns(&row.operation, p50_ns, upper)?;
            if candidate_p50_ns > planted_limit_ns {
                recorded_p50_ns = p50_ns;
                recorded_ci95_ns = [lower, upper];
                limit_ns = planted_limit_ns;
                planted_here = true;
                planted = true;
            }
        }
        let delta_pct = (candidate_p50_ns / recorded_p50_ns - 1.0) * 100.0;
        let compared = ComparedRow {
            operation: &row.operation,
            environment: row.environment.as_deref(),
            git_sha: row.git_sha.as_deref(),
            recorded_p50_ns,
            recorded_ci95_ns,
            p50_ns: candidate_p50_ns,
            ci95_ns: estimates
                .median
                .confidence_interval
                .map(|interval| [interval.lower_bound, interval.upper_bound]),
            limit_ns,
            allowance_pct: (limit_ns / recorded_p50_ns - 1.0) * 100.0,
            delta_pct,
            above: candidate_p50_ns > limit_ns,
            planted: planted_here,
        };
        println!(
            "[PHASE6] compared {}",
            serde_json::to_string(&compared)
                .map_err(|error| format!("cannot print the comparison: {error}"))?
        );
        if compared.above {
            regressions.push(format!(
                "{}: {:.2} -> {:.2} (+{:.2}%, limit {:.2}ns = \
                 max(p50*1.05, ci95_upper*{PHASE6_CI95_HEADROOM}, \
                 p50+{PHASE6_ABSOLUTE_NOISE_FLOOR_NS}ns))",
                row.operation, recorded_p50_ns, candidate_p50_ns, delta_pct, limit_ns
            ));
        }
    }

    if owned_rows == 0 {
        return Err(format!(
            "tracked Phase 6 baseline contains no rows for prefix {prefix:?}; \
             a gated bench binary must own at least one tracked row"
        ));
    }
    if compared_rows == 0 {
        // Every owned row was recorded on a different host class. A skip is
        // not a pass: fail closed so a worker-lottery mismatch can never be
        // cited as gate evidence.
        return Err(format!(
            "environment mismatch: all {owned_rows} rows under prefix {prefix:?} were recorded \
             on {:?}, but this run executed on {:?}; name the recording host with \
             `rch exec --worker`, or re-record the rows for this class \
             (docs/perf_runbook.md)",
            skipped_environments.iter().cloned().collect::<Vec<_>>(),
            current_env.as_deref().unwrap_or("<unresolved>")
        ));
    }

    if let Some(pct) = plant_pct
        && !planted
    {
        return Err(format!(
            "no slowdown planted: each of the {compared_rows} compared rows allows {pct}% or more"
        ));
    }

    if regressions.is_empty() {
        let skipped = owned_rows - compared_rows;
        println!(
            "[PHASE6] p50 gate passed: {compared_rows} of {owned_rows} tracked rows compared at \
             max(5.00%, ci95 envelope) under prefix {prefix:?} ({skipped} skipped as \
             other-host-class); rows under other prefixes and untracked Criterion rows are \
             outside this gate."
        );
        Ok(())
    } else {
        Err(format!(
            "p50 regressions (beyond max(5.00%, ci95 envelope)):\n  - {}",
            regressions.join("\n  - ")
        ))
    }
}
