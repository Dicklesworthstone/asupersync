//! Conformal exploration-budget estimates for schedule search.
//!
//! This module converts DPOR or seed-sweep novelty observations into a
//! deterministic stopping signal. The bound is intentionally scoped: it is a
//! finite-sample upper confidence bound on the binary novelty proportion under
//! exchangeability, not a proof that every reachable schedule class has been
//! enumerated.

use crate::lab::explorer::RunResult;
use serde::Serialize;

/// Configuration for conformal exploration-budget estimates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ExplorationBudgetConfig {
    /// Target miscoverage rate for the conformal novelty bound.
    pub alpha: f64,
    /// Desired coverage confidence, expressed as `1 - residual novelty`.
    pub target_coverage: f64,
    /// Minimum observations before a stop recommendation may be issued.
    pub min_samples: usize,
    /// Maximum additional existing-class runs considered for the recommendation.
    pub max_additional_runs: usize,
}

impl Default for ExplorationBudgetConfig {
    fn default() -> Self {
        Self {
            alpha: 0.05,
            target_coverage: 0.95,
            min_samples: 20,
            max_additional_runs: 1_000,
        }
    }
}

impl ExplorationBudgetConfig {
    /// Create a budget config with a target miscoverage and coverage level.
    #[must_use]
    pub fn new(alpha: f64, target_coverage: f64) -> Self {
        assert_valid_probability("alpha", alpha);
        assert_valid_probability("target_coverage", target_coverage);
        Self {
            alpha,
            target_coverage,
            ..Self::default()
        }
    }

    /// Set the minimum sample count required before stop recommendations.
    #[must_use]
    pub fn min_samples(mut self, samples: usize) -> Self {
        assert!(samples > 0, "min_samples must be greater than zero");
        self.min_samples = samples;
        self
    }

    /// Set the maximum additional run count considered by recommendations.
    #[must_use]
    pub fn max_additional_runs(mut self, runs: usize) -> Self {
        self.max_additional_runs = runs;
        self
    }
}

/// Explicit assumptions behind an exploration-budget estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ExplorationBudgetAssumptions {
    /// Observed runs are treated as exchangeable for conformal calibration.
    pub exchangeable_runs: bool,
    /// The novelty score is binary: `1.0` for a new class and `0.0` otherwise.
    pub binary_novelty_score: bool,
    /// Additional-run recommendations assume future added runs hit known classes.
    pub additional_runs_assume_existing_classes: bool,
}

impl Default for ExplorationBudgetAssumptions {
    fn default() -> Self {
        Self {
            exchangeable_runs: true,
            binary_novelty_score: true,
            additional_runs_assume_existing_classes: true,
        }
    }
}

/// Deterministic exploration-budget estimate.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExplorationBudgetEstimate {
    /// Total novelty observations consumed.
    pub total_runs: usize,
    /// Number of observations that discovered a new equivalence class.
    pub discoveries: usize,
    /// Empirical residual discovery rate, `discoveries / total_runs`, or `1.0`
    /// before the first calibration sample.
    pub residual_discovery_rate: f64,
    /// Finite-sample upper confidence bound for the residual discovery rate.
    pub conformal_upper_bound: f64,
    /// Target residual discovery rate, `1 - target_coverage`.
    pub target_residual_rate: f64,
    /// Requested coverage confidence.
    pub target_coverage: f64,
    /// Number of samples used by the conformal bound.
    pub calibration_samples: usize,
    /// Additional runs recommended before the target should be re-evaluated.
    pub recommended_additional_runs: usize,
    /// True when the conformal bound is at or below the target residual rate.
    pub target_met: bool,
    /// True when the recommendation hit `max_additional_runs` before the target.
    pub exhausted_recommendation: bool,
    /// Assumptions that scope this estimate.
    pub assumptions: ExplorationBudgetAssumptions,
}

/// Pure estimator for exploration-budget reports.
#[derive(Debug, Clone, Copy)]
pub struct ExplorationBudget;

impl ExplorationBudget {
    /// Estimate residual novelty from an ordered novelty-observation series.
    ///
    /// Each `true` value represents a run that discovered a new equivalence
    /// class; each `false` value represents an existing-class hit.
    #[must_use]
    pub fn estimate_from_novelty<I>(
        novelty: I,
        config: ExplorationBudgetConfig,
    ) -> ExplorationBudgetEstimate
    where
        I: IntoIterator<Item = bool>,
    {
        Self::estimate_from_flags(novelty.into_iter().collect(), config)
    }

    /// Estimate residual novelty directly from explorer run results. Runs
    /// without events are no observations and are left out.
    #[must_use]
    pub fn estimate_from_runs(
        runs: &[RunResult],
        config: ExplorationBudgetConfig,
    ) -> ExplorationBudgetEstimate {
        let observed = runs.iter().filter(|run| run.has_trace());
        Self::estimate_from_novelty(observed.map(|run| run.is_new_class), config)
    }

    /// Estimate residual novelty from aggregate counts.
    ///
    /// This is useful for serialized coverage reports that preserve discovery
    /// counts but not individual run order. The binary proportion bound is
    /// order-insensitive, so the aggregate path produces the same bound as a
    /// per-run series with the same counts.
    #[must_use]
    pub fn estimate_from_counts(
        total_runs: usize,
        discoveries: usize,
        config: ExplorationBudgetConfig,
    ) -> ExplorationBudgetEstimate {
        assert!(
            discoveries <= total_runs,
            "discoveries must not exceed total_runs"
        );
        let existing_hits = total_runs - discoveries;
        let mut novelty = Vec::with_capacity(total_runs);
        novelty.extend(std::iter::repeat_n(true, discoveries));
        novelty.extend(std::iter::repeat_n(false, existing_hits));
        Self::estimate_from_flags(novelty, config)
    }

    fn estimate_from_flags(
        novelty: Vec<bool>,
        config: ExplorationBudgetConfig,
    ) -> ExplorationBudgetEstimate {
        assert_valid_config(config);

        let total_runs = novelty.len();
        let discoveries = novelty.iter().filter(|&&is_new| is_new).count();
        let residual_discovery_rate = ratio(discoveries, total_runs);
        let target_residual_rate = 1.0 - config.target_coverage;
        let conformal_upper_bound =
            binary_novelty_upper_bound(&novelty, config.alpha, config.min_samples);
        let target_met = conformal_upper_bound <= target_residual_rate;
        let recommended_additional_runs = if target_met {
            0
        } else {
            recommended_existing_class_runs(&novelty, config)
        };
        let exhausted_recommendation = !target_met
            && recommended_additional_runs == config.max_additional_runs
            && !target_reached_after_existing_hits(&novelty, config, recommended_additional_runs);

        ExplorationBudgetEstimate {
            total_runs,
            discoveries,
            residual_discovery_rate,
            conformal_upper_bound,
            target_residual_rate,
            target_coverage: config.target_coverage,
            calibration_samples: total_runs,
            recommended_additional_runs,
            target_met,
            exhausted_recommendation,
            assumptions: ExplorationBudgetAssumptions::default(),
        }
    }
}

fn assert_valid_config(config: ExplorationBudgetConfig) {
    assert_valid_probability("alpha", config.alpha);
    assert_valid_probability("target_coverage", config.target_coverage);
    assert!(
        config.min_samples > 0,
        "min_samples must be greater than zero"
    );
}

fn assert_valid_probability(name: &str, value: f64) {
    assert!(
        value.is_finite() && value > 0.0 && value < 1.0,
        "{name} must be finite and in (0, 1)"
    );
}

fn ratio(numerator: usize, denominator: usize) -> f64 {
    if denominator == 0 {
        return 1.0;
    }
    numerator as f64 / denominator as f64
}

fn binary_novelty_upper_bound(novelty: &[bool], alpha: f64, min_samples: usize) -> f64 {
    if novelty.len() < min_samples {
        return 1.0;
    }
    let discoveries = novelty.iter().filter(|&&is_new| is_new).count();
    let empirical_rate = ratio(discoveries, novelty.len());
    let sample_count = novelty.len() as f64;
    let radius = ((1.0 / alpha).ln() / (2.0 * sample_count)).sqrt();
    (empirical_rate + radius).min(1.0)
}

fn recommended_existing_class_runs(novelty: &[bool], config: ExplorationBudgetConfig) -> usize {
    for additional in 0..=config.max_additional_runs {
        if target_reached_after_existing_hits(novelty, config, additional) {
            return additional;
        }
    }
    config.max_additional_runs
}

fn target_reached_after_existing_hits(
    novelty: &[bool],
    config: ExplorationBudgetConfig,
    additional: usize,
) -> bool {
    let mut projected = Vec::with_capacity(novelty.len() + additional);
    projected.extend_from_slice(novelty);
    projected.extend(std::iter::repeat_n(false, additional));
    binary_novelty_upper_bound(&projected, config.alpha, config.min_samples)
        <= 1.0 - config.target_coverage
}

#[cfg(test)]
#[path = "exploration_budget_inline_tests.rs"]
mod tests;
