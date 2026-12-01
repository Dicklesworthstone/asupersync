//! Plan DAG rewrites and rewrite policies.

use std::collections::BTreeSet;
use std::fmt::Write;

use super::analysis::SideConditionChecker;
use super::{PlanDag, PlanId, PlanNode};

/// Policy controlling which algebraic rewrites are allowed.
///
/// Each flag explicitly gates a category of algebraic laws.
/// Policies are explicit: no hidden assumptions about commutativity,
/// associativity, or other algebraic properties.
///
/// # Example
///
/// ```
/// use asupersync::plan::{RewritePolicy, RewriteRule};
///
/// // Conservative: associativity + restricted distributivity + timeout simplification
/// let conservative = RewritePolicy::conservative();
/// assert!(conservative.associativity);
/// assert!(conservative.distributivity);
/// assert!(conservative.timeout_simplification);
/// assert!(!conservative.commutativity);
/// assert!(conservative.require_binary_joins); // restricts distributivity
///
/// // Enable all algebraic laws
/// let permissive = RewritePolicy::assume_all();
/// assert!(permissive.commutativity);
/// assert!(permissive.distributivity);
///
/// // Custom policy: only specific laws
/// let custom = RewritePolicy::new()
///     .with_associativity(true)
///     .with_commutativity(true)
///     .with_distributivity(false)
///     .with_timeout_simplification(true);
///
/// // Check if a rule is permitted by a policy
/// assert!(conservative.permits(RewriteRule::JoinAssoc));
/// assert!(!conservative.permits(RewriteRule::JoinCommute));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct RewritePolicy {
    /// Allow associativity rewrites: `Join[Join[a,b], c] -> Join[a,b,c]`.
    ///
    /// Regrouping of joins and races without changing outcomes.
    pub associativity: bool,

    /// Allow commutativity rewrites: reorder children to canonical order.
    ///
    /// Only safe when children are pairwise independent.
    pub commutativity: bool,

    /// Allow distributivity rewrites: `Race[Join[s,a], Join[s,b]] -> Join[s, Race[a,b]]`.
    ///
    /// Deduplication of shared work across race branches.
    pub distributivity: bool,

    /// Require binary joins in distributivity rewrites (conservative mode).
    ///
    /// When true, DedupRaceJoin only applies to binary joins with leaf shared children.
    pub require_binary_joins: bool,

    /// Allow timeout simplification: `Timeout(d1, Timeout(d2, f)) -> Timeout(min(d1,d2), f)`.
    ///
    /// This is a pure simplification (tighter deadline never changes observable outcomes
    /// when the inner deadline is stricter), so it's enabled in all standard policies.
    pub timeout_simplification: bool,
}

impl Default for RewritePolicy {
    /// Default is conservative: associativity allowed, but not commutativity or distributivity.
    fn default() -> Self {
        Self::conservative()
    }
}

impl RewritePolicy {
    /// Create a new policy with all laws disabled.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            associativity: false,
            commutativity: false,
            distributivity: false,
            require_binary_joins: true,
            timeout_simplification: false,
        }
    }

    /// Conservative policy: associativity, restricted distributivity, and
    /// timeout simplification allowed, but not commutativity.
    ///
    /// Distributivity is enabled but restricted via `require_binary_joins`:
    /// `DedupRaceJoin` only fires on binary joins with leaf shared children.
    #[must_use]
    pub const fn conservative() -> Self {
        Self {
            associativity: true,
            commutativity: false,
            distributivity: true,
            require_binary_joins: true,
            timeout_simplification: true,
        }
    }

    /// Assume all algebraic laws hold: associativity, commutativity, distributivity,
    /// timeout simplification.
    ///
    /// Use when you know the combination operators are commutative/associative
    /// and children are independent.
    #[must_use]
    pub const fn assume_all() -> Self {
        Self {
            associativity: true,
            commutativity: true,
            distributivity: true,
            require_binary_joins: false,
            timeout_simplification: true,
        }
    }

    /// Builder: set associativity flag.
    #[must_use]
    pub const fn with_associativity(mut self, enabled: bool) -> Self {
        self.associativity = enabled;
        self
    }

    /// Builder: set commutativity flag.
    #[must_use]
    pub const fn with_commutativity(mut self, enabled: bool) -> Self {
        self.commutativity = enabled;
        self
    }

    /// Builder: set distributivity flag.
    #[must_use]
    pub const fn with_distributivity(mut self, enabled: bool) -> Self {
        self.distributivity = enabled;
        self
    }

    /// Builder: set require_binary_joins flag.
    #[must_use]
    pub const fn with_require_binary_joins(mut self, enabled: bool) -> Self {
        self.require_binary_joins = enabled;
        self
    }

    /// Builder: set timeout_simplification flag.
    #[must_use]
    pub const fn with_timeout_simplification(mut self, enabled: bool) -> Self {
        self.timeout_simplification = enabled;
        self
    }

    /// Returns true if associativity rewrites are allowed.
    #[must_use]
    pub const fn allows_associative(self) -> bool {
        self.associativity
    }

    /// Returns true if commutativity rewrites are allowed.
    #[must_use]
    pub const fn allows_commutative(self) -> bool {
        self.commutativity
    }

    /// Returns true if shared non-leaf children are allowed in distributivity rewrites.
    #[must_use]
    pub const fn allows_shared_non_leaf(self) -> bool {
        self.distributivity && !self.require_binary_joins
    }

    /// Returns true if distributivity rewrites require binary joins.
    #[must_use]
    pub const fn requires_binary_joins(self) -> bool {
        self.require_binary_joins
    }

    /// Returns true if timeout simplification is allowed.
    #[must_use]
    pub const fn allows_timeout_simplification(self) -> bool {
        self.timeout_simplification
    }

    /// Returns true if the policy allows a specific algebraic law.
    #[must_use]
    pub const fn allows_law(self, law: AlgebraicLaw) -> bool {
        match law {
            AlgebraicLaw::Associativity => self.associativity,
            AlgebraicLaw::Commutativity => self.commutativity,
            AlgebraicLaw::Distributivity => self.distributivity,
            AlgebraicLaw::TimeoutSimplification => self.timeout_simplification,
        }
    }

    /// Returns true if the policy permits a given rewrite rule.
    ///
    /// A rule is permitted when the policy enables **all** of its required
    /// algebraic laws (as declared by [`RewriteRule::required_laws`]).
    #[must_use]
    pub fn permits(self, rule: RewriteRule) -> bool {
        rule.required_laws().iter().all(|law| self.allows_law(*law))
    }
}

// Backward compatibility: allow using the old enum-like names
impl RewritePolicy {
    /// Backward-compatible alias for `conservative()`.
    #[deprecated(since = "0.1.0", note = "use RewritePolicy::conservative() instead")]
    #[allow(non_upper_case_globals)]
    pub const Conservative: Self = Self::conservative();

    /// Backward-compatible alias for `assume_all()`.
    #[deprecated(since = "0.1.0", note = "use RewritePolicy::assume_all() instead")]
    #[allow(non_upper_case_globals)]
    pub const AssumeAssociativeComm: Self = Self::assume_all();
}

/// Algebraic laws that a rewrite rule may require.
///
/// Each variant maps to a flag in [`RewritePolicy`]. A rule can only fire
/// when the policy enables **all** of its required laws.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlgebraicLaw {
    /// Regrouping: `Op[Op[a,b], c] -> Op[a,b,c]`.
    Associativity,
    /// Reordering: `Op[a,b] -> Op[b,a]` (canonical order).
    Commutativity,
    /// Shared-child dedup: `Race[Join[s,a], Join[s,b]] -> Join[s, Race[a,b]]`.
    Distributivity,
    /// Nested timeout collapse: `Timeout(d1, Timeout(d2, f)) -> Timeout(min(d1,d2), f)`.
    TimeoutSimplification,
}

/// Declarative schema for a rewrite rule.
#[derive(Debug, Clone, Copy)]
pub struct RewriteRuleSchema {
    /// Pattern shape (lhs).
    pub pattern: &'static str,
    /// Replacement shape (rhs).
    pub replacement: &'static str,
    /// Side conditions that must hold.
    pub side_conditions: &'static [&'static str],
    /// Human-readable explanation.
    pub explanation: &'static str,
}

/// Rewrite rules available for plan DAGs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewriteRule {
    /// Associativity for joins: `Join[Join[a,b], c] -> Join[a,b,c]`.
    JoinAssoc,
    /// Associativity for races: `Race[Race[a,b], c] -> Race[a,b,c]`.
    RaceAssoc,
    /// Commutativity for joins (deterministic canonical order).
    JoinCommute,
    /// Commutativity for races (deterministic canonical order).
    RaceCommute,
    /// Minimize nested timeouts: Timeout(d1, Timeout(d2, f)) -> Timeout(min(d1,d2), f).
    TimeoutMin,
    /// Dedupe a shared child across a race of joins.
    DedupRaceJoin,
}

const ALL_REWRITE_RULES: &[RewriteRule] = &[
    RewriteRule::JoinAssoc,
    RewriteRule::RaceAssoc,
    RewriteRule::JoinCommute,
    RewriteRule::RaceCommute,
    RewriteRule::TimeoutMin,
    RewriteRule::DedupRaceJoin,
];

impl RewriteRule {
    /// Returns the full rule schema (pattern, replacement, side conditions, explanation).
    #[must_use]
    pub fn schema(self) -> RewriteRuleSchema {
        match self {
            Self::JoinAssoc => RewriteRuleSchema {
                pattern: "Join[Join[a,b], c]",
                replacement: "Join[a,b,c]",
                side_conditions: &[
                    "policy allows associativity",
                    "obligations safe (before/after)",
                    "cancel safe (before/after)",
                    "budget monotone (after <= before)",
                ],
                explanation: "Associativity of join: regrouping does not change outcomes.",
            },
            Self::RaceAssoc => RewriteRuleSchema {
                pattern: "Race[Race[a,b], c]",
                replacement: "Race[a,b,c]",
                side_conditions: &[
                    "policy allows associativity",
                    "obligations safe (before/after)",
                    "cancel safe (before/after)",
                    "budget monotone (after <= before)",
                ],
                explanation: "Associativity of race: regrouping preserves winner set.",
            },
            Self::JoinCommute => RewriteRuleSchema {
                pattern: "Join[a,b]",
                replacement: "Join[b,a] (canonical order)",
                side_conditions: &[
                    "policy allows commutativity",
                    "children pairwise independent",
                    "deterministic child order",
                    "obligations safe (before/after)",
                    "cancel safe (before/after)",
                    "budget monotone (after <= before)",
                ],
                explanation: "Commutativity of join when children are independent.",
            },
            Self::RaceCommute => RewriteRuleSchema {
                pattern: "Race[a,b]",
                replacement: "Race[b,a] (canonical order)",
                side_conditions: &[
                    "policy allows commutativity",
                    "children pairwise independent",
                    "deterministic child order",
                    "obligations safe (before/after)",
                    "cancel safe (before/after)",
                    "budget monotone (after <= before)",
                ],
                explanation: "Commutativity of race when children are independent.",
            },
            Self::TimeoutMin => RewriteRuleSchema {
                pattern: "Timeout(d1, Timeout(d2, f))",
                replacement: "Timeout(min(d1,d2), f)",
                side_conditions: &[
                    "obligations safe (before/after)",
                    "cancel safe (before/after)",
                    "budget monotone (after <= before)",
                ],
                explanation: "Nested timeouts reduce to the tighter deadline.",
            },
            Self::DedupRaceJoin => RewriteRuleSchema {
                pattern: "Race[Join[s,a], Join[s,b]]",
                replacement: "Join[s, Race[a,b]]",
                side_conditions: &[
                    "policy allows shared-child law",
                    "shared child leaf if conservative",
                    "joins binary if conservative",
                    "obligations safe (before/after)",
                    "cancel safe (before/after)",
                    "budget monotone (after <= before)",
                ],
                explanation: "Race/Join distributivity with shared work dedup.",
            },
        }
    }

    /// Returns all known rules in a stable order.
    #[must_use]
    pub fn all() -> &'static [Self] {
        ALL_REWRITE_RULES
    }

    /// Returns the algebraic laws required for this rule to fire.
    ///
    /// The policy must enable **all** returned laws for the rule to be permitted.
    #[must_use]
    pub fn required_laws(self) -> &'static [AlgebraicLaw] {
        match self {
            Self::JoinAssoc | Self::RaceAssoc => &[AlgebraicLaw::Associativity],
            Self::JoinCommute | Self::RaceCommute => &[AlgebraicLaw::Commutativity],
            Self::TimeoutMin => &[AlgebraicLaw::TimeoutSimplification],
            Self::DedupRaceJoin => &[AlgebraicLaw::Distributivity],
        }
    }
}

/// A single rewrite step applied to the plan DAG.
#[derive(Debug, Clone)]
pub struct RewriteStep {
    /// The rewrite rule applied.
    pub rule: RewriteRule,
    /// Node replaced by the rewrite.
    pub before: PlanId,
    /// Node introduced by the rewrite.
    pub after: PlanId,
    /// Human-readable explanation of the change.
    pub detail: String,
}

/// Report describing all rewrites applied to a plan DAG.
#[derive(Debug, Default, Clone)]
pub struct RewriteReport {
    steps: Vec<RewriteStep>,
}

impl RewriteReport {
    /// Returns the applied rewrite steps.
    #[must_use]
    pub fn steps(&self) -> &[RewriteStep] {
        &self.steps
    }

    /// Returns true if no rewrites were applied.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Returns a human-readable summary of rewrite steps.
    #[must_use]
    pub fn summary(&self) -> String {
        if self.steps.is_empty() {
            return "no rewrites applied".to_string();
        }

        let mut out = String::new();
        for (idx, step) in self.steps.iter().enumerate() {
            let _ = writeln!(
                out,
                "{}. {:?}: {} ({} -> {})",
                idx + 1,
                step.rule,
                step.detail,
                step.before.index(),
                step.after.index()
            );
        }
        out
    }
}

impl PlanDag {
    /// Apply rewrite rules to the plan DAG using the provided policy.
    pub fn apply_rewrites(
        &mut self,
        policy: RewritePolicy,
        rules: &[RewriteRule],
    ) -> RewriteReport {
        let mut report = RewriteReport::default();
        let original_len = self.nodes.len();

        for idx in 0..original_len {
            let id = PlanId::new(idx);
            for rule in rules {
                if let Some(step) = self.apply_rule_checked(id, policy, *rule) {
                    report.steps.push(step);
                    break; // node replaced — don't apply more rules to the orphaned original
                }
            }
        }

        report
    }

    fn apply_rule_checked(
        &mut self,
        id: PlanId,
        policy: RewritePolicy,
        rule: RewriteRule,
    ) -> Option<RewriteStep> {
        let node = self.node(id)?;
        let matches_target = match rule {
            RewriteRule::JoinAssoc | RewriteRule::JoinCommute => {
                matches!(node, PlanNode::Join { .. })
            }
            RewriteRule::RaceAssoc | RewriteRule::RaceCommute | RewriteRule::DedupRaceJoin => {
                matches!(node, PlanNode::Race { .. })
            }
            RewriteRule::TimeoutMin => matches!(node, PlanNode::Timeout { .. }),
        };
        // Leaves and unrelated operators cannot match. Avoid copying the
        // entire plan arena just to rediscover that for each offered rule.
        if !matches_target || !policy.permits(rule) {
            return None;
        }
        let mut scratch = (*self).clone();
        let step = scratch.apply_rule_unchecked(id, policy, rule)?;
        let checker = SideConditionChecker::new(&scratch);
        if check_side_conditions(rule, policy, &checker, &scratch, step.before, step.after).is_err()
        {
            return None;
        }
        *self = scratch;
        Some(step)
    }

    pub(super) fn apply_rule_unchecked(
        &mut self,
        id: PlanId,
        policy: RewritePolicy,
        rule: RewriteRule,
    ) -> Option<RewriteStep> {
        match rule {
            RewriteRule::JoinAssoc => self.rewrite_join_assoc(id, policy),
            RewriteRule::RaceAssoc => self.rewrite_race_assoc(id, policy),
            RewriteRule::JoinCommute => self.rewrite_join_commute(id, policy),
            RewriteRule::RaceCommute => self.rewrite_race_commute(id, policy),
            RewriteRule::TimeoutMin => self.rewrite_timeout_min(id, policy),
            RewriteRule::DedupRaceJoin => self.rewrite_dedup_race_join(id, policy),
        }
    }

    fn rewrite_join_assoc(&mut self, id: PlanId, policy: RewritePolicy) -> Option<RewriteStep> {
        if !policy.allows_associative() {
            return None;
        }
        let PlanNode::Join { children } = self.node(id)?.clone() else {
            return None;
        };
        let mut flattened = Vec::with_capacity(children.len());
        let mut changed = false;
        for child in children {
            match self.node(child)? {
                PlanNode::Join { children } => {
                    flattened.extend(children.iter().copied());
                    changed = true;
                }
                _ => flattened.push(child),
            }
        }
        if !changed {
            return None;
        }

        let new_join_id = self.push_node(PlanNode::Join {
            children: flattened,
        });
        self.replace_parents(id, new_join_id);
        if self.root == Some(id) {
            self.root = Some(new_join_id);
        }
        Some(RewriteStep {
            rule: RewriteRule::JoinAssoc,
            before: id,
            after: new_join_id,
            detail: "flattened nested join".to_string(),
        })
    }

    fn rewrite_race_assoc(&mut self, id: PlanId, policy: RewritePolicy) -> Option<RewriteStep> {
        if !policy.allows_associative() {
            return None;
        }
        let PlanNode::Race { children } = self.node(id)?.clone() else {
            return None;
        };
        let mut flattened = Vec::with_capacity(children.len());
        let mut changed = false;
        for child in children {
            match self.node(child)? {
                PlanNode::Race { children } => {
                    flattened.extend(children.iter().copied());
                    changed = true;
                }
                _ => flattened.push(child),
            }
        }
        if !changed {
            return None;
        }

        let new_race_id = self.push_node(PlanNode::Race {
            children: flattened,
        });
        self.replace_parents(id, new_race_id);
        if self.root == Some(id) {
            self.root = Some(new_race_id);
        }
        Some(RewriteStep {
            rule: RewriteRule::RaceAssoc,
            before: id,
            after: new_race_id,
            detail: "flattened nested race".to_string(),
        })
    }

    fn rewrite_join_commute(&mut self, id: PlanId, policy: RewritePolicy) -> Option<RewriteStep> {
        if !policy.allows_commutative() {
            return None;
        }
        let PlanNode::Join { children } = self.node(id)?.clone() else {
            return None;
        };
        if children.len() < 2 {
            return None;
        }
        let mut ordered = children.clone();
        ordered.sort_by_key(|child| child.index());
        if ordered == children {
            return None;
        }
        let new_join_id = self.push_node(PlanNode::Join { children: ordered });
        self.replace_parents(id, new_join_id);
        if self.root == Some(id) {
            self.root = Some(new_join_id);
        }
        Some(RewriteStep {
            rule: RewriteRule::JoinCommute,
            before: id,
            after: new_join_id,
            detail: "reordered join children into canonical order".to_string(),
        })
    }

    fn rewrite_race_commute(&mut self, id: PlanId, policy: RewritePolicy) -> Option<RewriteStep> {
        if !policy.allows_commutative() {
            return None;
        }
        let PlanNode::Race { children } = self.node(id)?.clone() else {
            return None;
        };
        if children.len() < 2 {
            return None;
        }
        let mut ordered = children.clone();
        ordered.sort_by_key(|child| child.index());
        if ordered == children {
            return None;
        }
        let new_race_id = self.push_node(PlanNode::Race { children: ordered });
        self.replace_parents(id, new_race_id);
        if self.root == Some(id) {
            self.root = Some(new_race_id);
        }
        Some(RewriteStep {
            rule: RewriteRule::RaceCommute,
            before: id,
            after: new_race_id,
            detail: "reordered race children into canonical order".to_string(),
        })
    }

    fn rewrite_timeout_min(&mut self, id: PlanId, policy: RewritePolicy) -> Option<RewriteStep> {
        if !policy.allows_timeout_simplification() {
            return None;
        }
        let PlanNode::Timeout { child, duration } = self.node(id)?.clone() else {
            return None;
        };
        let PlanNode::Timeout {
            child: inner_child,
            duration: inner_duration,
        } = self.node(child)?.clone()
        else {
            return None;
        };
        let min_duration = if duration <= inner_duration {
            duration
        } else {
            inner_duration
        };
        let new_timeout_id = self.push_node(PlanNode::Timeout {
            child: inner_child,
            duration: min_duration,
        });
        self.replace_parents(id, new_timeout_id);
        if self.root == Some(id) {
            self.root = Some(new_timeout_id);
        }
        Some(RewriteStep {
            rule: RewriteRule::TimeoutMin,
            before: id,
            after: new_timeout_id,
            detail: "collapsed nested timeouts".to_string(),
        })
    }

    fn rewrite_dedup_race_join(
        &mut self,
        id: PlanId,
        policy: RewritePolicy,
    ) -> Option<RewriteStep> {
        let PlanNode::Race { children } = self.node(id)?.clone() else {
            return None;
        };

        if children.len() < 2 {
            return None;
        }

        if policy.requires_binary_joins() && children.len() != 2 {
            return None;
        }

        let mut join_children = Vec::with_capacity(children.len());
        for child in &children {
            match self.node(*child)? {
                PlanNode::Join { children } => {
                    if policy.requires_binary_joins() && children.len() != 2 {
                        return None;
                    }
                    join_children.push((*child, children.clone()));
                }
                _ => return None,
            }
        }

        if policy.requires_binary_joins() {
            for (_, join_nodes) in &join_children {
                let mut unique = BTreeSet::new();
                for child in join_nodes {
                    if !unique.insert(*child) {
                        return None;
                    }
                }
            }
        }

        let mut intersection: BTreeSet<PlanId> = join_children[0].1.iter().copied().collect();
        for (_, join_nodes) in join_children.iter().skip(1) {
            let set: BTreeSet<PlanId> = join_nodes.iter().copied().collect();
            intersection.retain(|id| set.contains(id));
        }

        if intersection.len() != 1 {
            return None;
        }

        let shared = *intersection.iter().next()?;

        if !policy.allows_shared_non_leaf() {
            match self.node(shared) {
                Some(PlanNode::Leaf { .. }) => {}
                _ => return None,
            }
        }

        let mut race_branches = Vec::with_capacity(join_children.len());
        for (_, join_nodes) in &join_children {
            let mut remaining: Vec<PlanId> = join_nodes.clone();
            let pos = remaining.iter().position(|id| *id == shared)?;
            remaining.remove(pos);
            if remaining.is_empty() {
                return None;
            }
            if policy.requires_binary_joins() && remaining.len() != 1 {
                return None;
            }
            if remaining.len() == 1 {
                race_branches.push(remaining.remove(0));
            } else {
                let join_id = self.push_node(PlanNode::Join {
                    children: remaining,
                });
                race_branches.push(join_id);
            }
        }

        let race_id = if race_branches.len() == 1 {
            race_branches[0]
        } else {
            self.push_node(PlanNode::Race {
                children: race_branches,
            })
        };

        let new_join_id = self.push_node(PlanNode::Join {
            children: vec![shared, race_id],
        });

        self.replace_parents(id, new_join_id);
        if self.root == Some(id) {
            self.root = Some(new_join_id);
        }

        Some(RewriteStep {
            rule: RewriteRule::DedupRaceJoin,
            before: id,
            after: new_join_id,
            detail: format!(
                "deduped shared child {} across {} joins",
                shared.index(),
                join_children.len()
            ),
        })
    }

    fn replace_parents(&mut self, old: PlanId, new: PlanId) {
        for parent in self.parent_map(old) {
            if let Some(node) = self.nodes.get_mut(parent.index()) {
                match node {
                    PlanNode::Join { children } | PlanNode::Race { children } => {
                        for child in children.iter_mut() {
                            if *child == old {
                                *child = new;
                            }
                        }
                    }
                    PlanNode::Timeout { child, .. } => {
                        if *child == old {
                            *child = new;
                        }
                    }
                    PlanNode::Leaf { .. } => {}
                }
            }
        }
    }

    fn parent_map(&self, target: PlanId) -> Vec<PlanId> {
        let mut parents = Vec::new();
        for (idx, node) in self.nodes.iter().enumerate() {
            let id = PlanId::new(idx);
            for child in node.children() {
                if child == target {
                    parents.push(id);
                }
            }
        }
        parents
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn check_side_conditions(
    rule: RewriteRule,
    policy: RewritePolicy,
    checker: &SideConditionChecker<'_>,
    dag: &PlanDag,
    before: PlanId,
    after: PlanId,
) -> Result<(), String> {
    if !policy.permits(rule) {
        return Err(format!("policy disallows {rule:?}"));
    }
    if !checker.obligations_safe(before) {
        return Err("obligations not safe before rewrite".to_string());
    }
    if !checker.obligations_safe(after) {
        return Err("obligations not safe after rewrite".to_string());
    }
    let affects_race_loser_drain = matches!(
        rule,
        RewriteRule::RaceAssoc | RewriteRule::RaceCommute | RewriteRule::DedupRaceJoin
    );
    if affects_race_loser_drain {
        if !checker.cancel_safe(after) {
            return Err("race rewrite result is not cancel-safe".to_string());
        }
        if !checker.rewrite_preserves_loser_drain(before, after) {
            return Err("rewrite violates loser-drain preservation".to_string());
        }
    } else {
        if !checker.cancel_safe(before) {
            return Err("cancel safety not satisfied before rewrite".to_string());
        }
        if !checker.cancel_safe(after) {
            return Err("cancel safety not satisfied after rewrite".to_string());
        }
    }
    if !checker.rewrite_preserves_budget(before, after) {
        return Err("budget monotonicity violated".to_string());
    }

    // --- Cancellation / obligation safety side conditions (bd-3a1g) ---

    // No rewrite may introduce new obligation leak candidates.
    if !checker.rewrite_no_new_obligation_leaks(before, after) {
        return Err("rewrite introduces new obligation leak candidates".to_string());
    }

    // Join-affecting rewrites must preserve finalize ordering.
    if matches!(
        rule,
        RewriteRule::JoinAssoc | RewriteRule::JoinCommute | RewriteRule::DedupRaceJoin
    ) && !checker.rewrite_preserves_finalize_order(before, after)
    {
        return Err("rewrite violates finalize ordering preservation".to_string());
    }

    match rule {
        RewriteRule::JoinAssoc | RewriteRule::RaceAssoc => {
            if !policy.allows_associative() {
                return Err("policy disallows associativity".to_string());
            }
        }
        RewriteRule::JoinCommute => {
            if !policy.allows_commutative() {
                return Err("policy disallows join commutation".to_string());
            }
            let PlanNode::Join { children } = dag
                .node(before)
                .ok_or_else(|| "missing before join".to_string())?
            else {
                return Err("before node is not Join".to_string());
            };
            if !checker.children_pairwise_independent(children) {
                return Err("join children not pairwise independent".to_string());
            }
            let PlanNode::Join {
                children: after_children,
            } = dag
                .node(after)
                .ok_or_else(|| "missing after join".to_string())?
            else {
                return Err("after node is not Join".to_string());
            };
            if !same_children_unordered(children, after_children) {
                return Err("join children mismatch after commutation".to_string());
            }
            if !is_sorted_children(after_children) {
                return Err("join children not in canonical order".to_string());
            }
        }
        RewriteRule::RaceCommute => {
            if !policy.allows_commutative() {
                return Err("policy disallows race commutation".to_string());
            }
            let PlanNode::Race { children } = dag
                .node(before)
                .ok_or_else(|| "missing before race".to_string())?
            else {
                return Err("before node is not Race".to_string());
            };
            if !checker.children_pairwise_independent(children) {
                return Err("race children not pairwise independent".to_string());
            }
            let PlanNode::Race {
                children: after_children,
            } = dag
                .node(after)
                .ok_or_else(|| "missing after race".to_string())?
            else {
                return Err("after node is not Race".to_string());
            };
            if !same_children_unordered(children, after_children) {
                return Err("race children mismatch after commutation".to_string());
            }
            if !is_sorted_children(after_children) {
                return Err("race children not in canonical order".to_string());
            }
        }
        RewriteRule::TimeoutMin => {
            if !policy.allows_timeout_simplification() {
                return Err("policy disallows timeout simplification".to_string());
            }
            let PlanNode::Timeout { child, duration } = dag
                .node(before)
                .ok_or_else(|| "missing before timeout".to_string())?
            else {
                return Err("before node is not Timeout".to_string());
            };
            let PlanNode::Timeout {
                child: inner_child,
                duration: inner_duration,
            } = dag
                .node(*child)
                .ok_or_else(|| "missing inner timeout".to_string())?
            else {
                return Err("before timeout child is not Timeout".to_string());
            };
            let PlanNode::Timeout {
                child: after_child,
                duration: after_duration,
            } = dag
                .node(after)
                .ok_or_else(|| "missing after timeout".to_string())?
            else {
                return Err("after node is not Timeout".to_string());
            };
            let min_duration = if duration <= inner_duration {
                duration
            } else {
                inner_duration
            };
            if after_child != inner_child {
                return Err("timeout min child mismatch".to_string());
            }
            if after_duration != min_duration {
                return Err("timeout min duration mismatch".to_string());
            }
        }
        RewriteRule::DedupRaceJoin => {
            let PlanNode::Race { children } = dag
                .node(before)
                .ok_or_else(|| "missing before race".to_string())?
            else {
                return Err("before node is not Race".to_string());
            };
            if children.len() < 2 {
                return Err("dedup requires race with at least 2 children".to_string());
            }
            if policy.requires_binary_joins() && children.len() != 2 {
                return Err("policy requires binary joins".to_string());
            }

            let mut join_children: Vec<Vec<PlanId>> = Vec::with_capacity(children.len());
            for child in children {
                let PlanNode::Join { children } = dag
                    .node(*child)
                    .ok_or_else(|| "missing join child".to_string())?
                else {
                    return Err("race child is not Join".to_string());
                };
                if policy.requires_binary_joins() && children.len() != 2 {
                    return Err("policy requires binary joins".to_string());
                }
                join_children.push(children.clone());
            }

            let mut intersection: BTreeSet<PlanId> = join_children[0].iter().copied().collect();
            for nodes in join_children.iter().skip(1) {
                let set: BTreeSet<PlanId> = nodes.iter().copied().collect();
                intersection.retain(|id| set.contains(id));
            }
            if intersection.len() != 1 {
                return Err("dedup requires exactly one shared child".to_string());
            }
            let shared = *intersection.iter().next().expect("len == 1");
            // The result factors the shared node into the first Join slot.
            // Moving a later source child there changes ordered outputs and
            // requires the caller's explicit commutativity authorization.
            if !policy.allows_commutative()
                && join_children
                    .iter()
                    .any(|children| children.first() != Some(&shared))
            {
                return Err(
                    "dedup requires a shared prefix unless commutativity is enabled".to_string(),
                );
            }
            if !policy.allows_shared_non_leaf() {
                match dag.node(shared) {
                    Some(PlanNode::Leaf { .. }) => {}
                    _ => return Err("shared child must be Leaf in conservative policy".to_string()),
                }
            }

            let PlanNode::Join {
                children: after_children,
            } = dag
                .node(after)
                .ok_or_else(|| "missing after join".to_string())?
            else {
                return Err("after node is not Join".to_string());
            };
            if after_children.len() != 2 {
                return Err("after join must have exactly two children".to_string());
            }
            // Deduplication does not authorize an implicit commute. Preserve
            // the shared-first result and the original race/branch order;
            // callers can request an explicit commutation pass separately.
            if after_children[0] != shared {
                return Err("after join must place the shared child first".to_string());
            }
            let Some(PlanNode::Race {
                children: actual_branches,
            }) = dag.node(after_children[1])
            else {
                return Err("after join must contain the residual race".to_string());
            };
            if actual_branches.len() != join_children.len() {
                return Err("dedup race-join branch count mismatch".to_string());
            }

            for (nodes, branch) in join_children.iter().zip(actual_branches) {
                let mut remaining = nodes.clone();
                let shared_position = remaining
                    .iter()
                    .position(|id| *id == shared)
                    .expect("intersection contains shared child");
                // Match the rewrite itself: remove one occurrence, not every
                // occurrence of the shared node in a permissive-policy join.
                remaining.remove(shared_position);
                if remaining.is_empty() {
                    return Err("dedup rewrite has empty branch".to_string());
                }
                if policy.requires_binary_joins() && remaining.len() != 1 {
                    return Err("policy requires binary joins".to_string());
                }
                if remaining.len() == 1 {
                    // A residual node can itself be a Join. It is retained by
                    // identity, not silently flattened into its descendants.
                    if *branch != remaining[0] {
                        return Err("dedup race-join branch identity mismatch".to_string());
                    }
                } else {
                    let Some(PlanNode::Join { children }) = dag.node(*branch) else {
                        return Err("dedup residual branch must be a Join".to_string());
                    };
                    if *children != remaining {
                        return Err("dedup race-join branch order mismatch".to_string());
                    }
                }
            }
        }
    }

    Ok(())
}

fn same_children_unordered(a: &[PlanId], b: &[PlanId]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut left = a.to_vec();
    let mut right = b.to_vec();
    left.sort_by_key(|id| id.index());
    right.sort_by_key(|id| id.index());
    left == right
}

fn is_sorted_children(children: &[PlanId]) -> bool {
    children
        .windows(2)
        .all(|pair| pair[0].index() <= pair[1].index())
}

#[cfg(test)]
#[path = "rewrite_inline_tests.rs"]
mod tests;
