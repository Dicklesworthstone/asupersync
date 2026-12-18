//! Kernel profile annex (FrankenOS UCR-21, `asupersync-fos-ucr-21-vjz`).
//!
//! Interprets `tests/fixtures/kernel_profile/ucr21_cases.txt` under rules K1-K11 of
//! `asupersync_v4_formal_semantics.md` §12, checks conservation (K6) and attribute
//! monotonicity (K7) after every step, requires every annex rule to be exercised, and
//! requires each seeded defect of §12.6 to be caught by a case that cites the rule it breaks.

use asupersync::{Budget, CapabilityBudget, Time};
use std::collections::{BTreeMap, BTreeSet};

const FIXTURE: &str = include_str!("fixtures/kernel_profile/ucr21_cases.txt");
const SEMANTICS: &str = include_str!("../asupersync_v4_formal_semantics.md");

const CASES: [&str; 6] = [
    "carve-refuse-spend-return",
    "vector-over-carve",
    "priority-increase-attempt",
    "expired-drain-g0",
    "leak-abort-at-exit",
    "close-revokes-homed-objects",
];

const COST: usize = 0;
const CPU: usize = 1;

/// One seeded defect per row of the §12.6 table, with the rule it violates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mutant {
    None,
    PriorityMax,
    PartialDebit,
    ReturnGrant,
    ForceInG0,
    LeakKeepsEscrow,
    CloseKeepsObjects,
}

const MUTANTS: [(Mutant, &str); 6] = [
    (Mutant::PriorityMax, "kp.budget.meet_attributes"),
    (Mutant::PartialDebit, "kp.budget.carve_refused"),
    (Mutant::ReturnGrant, "kp.budget.return"),
    (Mutant::ForceInG0, "kp.close.forced_finalization_required"),
    (Mutant::LeakKeepsEscrow, "kp.close.leak_abort"),
    (Mutant::CloseKeepsObjects, "kp.close.retire_authority"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Open,
    Closing,
    Draining,
    Finalizing,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cleanup {
    Untimed,
    Pending,
    Finished,
    Expired,
}

#[derive(Clone, Debug)]
struct Account {
    parent: Option<usize>,
    grant: [u64; 2],
    ceiling: u64,
    deadline: u64,
    free: [u64; 2],
    escrow: [u64; 2],
    spent: [u64; 2],
    grace: Option<u64>,
    phase: Phase,
    cleanup: Cleanup,
}

struct Permit {
    owner: usize,
    amount: u64,
    live: bool,
}

struct Object {
    home: usize,
    value: u64,
    revoked: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Ok,
    Child(usize),
    Permit(usize),
    Exited(usize),
    Handle(String),
    Value(u64),
}

type Step = Result<Reply, &'static str>;

struct Kernel {
    mutant: Mutant,
    accounts: Vec<Account>,
    permits: Vec<Permit>,
    objects: Vec<Object>,
    /// Handle label -> (owner, object). A removed entry is stale.
    entries: BTreeMap<String, (usize, usize)>,
}

impl Kernel {
    fn root(mutant: Mutant, cost: u64, cpu: u64, ceiling: u64, deadline: u64) -> Self {
        Self {
            mutant,
            accounts: vec![Account {
                parent: None,
                grant: [cost, cpu],
                ceiling,
                deadline,
                free: [cost, cpu],
                escrow: [0, 0],
                spent: [0, 0],
                grace: None,
                phase: Phase::Open,
                cleanup: Cleanup::Untimed,
            }],
            permits: Vec::new(),
            objects: Vec::new(),
            entries: BTreeMap::new(),
        }
    }

    fn account(&self, r: usize) -> Result<&Account, &'static str> {
        self.accounts.get(r).ok_or("no_region")
    }

    fn open(&self, r: usize) -> Result<(), &'static str> {
        if self.account(r)?.phase == Phase::Open {
            Ok(())
        } else {
            Err("closing")
        }
    }

    /// K1, K2, K3.
    fn carve(
        &mut self,
        p: usize,
        amount: [u64; 2],
        grace: Option<u64>,
        ceiling: u64,
        deadline: u64,
    ) -> Step {
        self.open(p)?;
        let parent = self.account(p)?.clone();
        let ceiling = if self.mutant == Mutant::PriorityMax {
            ceiling.max(parent.ceiling)
        } else {
            ceiling.min(parent.ceiling)
        };
        let deadline = deadline.min(parent.deadline);
        if deadline == 0 {
            return Err("deadline_elapsed");
        }
        let g = grace.unwrap_or(0);
        if g > amount[CPU] {
            return Err("exhausted");
        }
        if self.mutant == Mutant::PartialDebit && amount[COST] <= parent.free[COST] {
            // Defect: publish the cost debit before the cpu check.
            self.accounts[p].free[COST] -= amount[COST];
            if amount[CPU] > parent.free[CPU] {
                return Err("exhausted");
            }
            self.accounts[p].free[COST] += amount[COST];
        }
        if amount[COST] > parent.free[COST] || amount[CPU] > parent.free[CPU] {
            return Err("exhausted");
        }
        let payer = &mut self.accounts[p];
        payer.free[COST] -= amount[COST];
        payer.free[CPU] -= amount[CPU];
        self.accounts.push(Account {
            parent: Some(p),
            grant: amount,
            ceiling,
            deadline,
            free: [amount[COST], amount[CPU] - g],
            escrow: [0, 0],
            spent: [0, 0],
            grace,
            phase: Phase::Open,
            cleanup: Cleanup::Untimed,
        });
        Ok(Reply::Child(self.accounts.len() - 1))
    }

    /// K4.
    fn spend(&mut self, r: usize, d: usize, n: u64) -> Step {
        self.open(r)?;
        let a = &mut self.accounts[r];
        if n > a.free[d] {
            return Err("exhausted");
        }
        a.free[d] -= n;
        a.spent[d] += n;
        Ok(Reply::Ok)
    }

    fn reserve(&mut self, r: usize, n: u64) -> Step {
        self.open(r)?;
        let a = &mut self.accounts[r];
        if n > a.free[COST] {
            return Err("exhausted");
        }
        a.free[COST] -= n;
        a.escrow[COST] += n;
        self.permits.push(Permit {
            owner: r,
            amount: n,
            live: true,
        });
        Ok(Reply::Permit(self.permits.len() - 1))
    }

    /// §3.2 cancel-request, propagated to every live descendant.
    fn cancel(&mut self, r: usize) -> Step {
        if r == 0 {
            return Err("denied");
        }
        self.open(r)?;
        self.accounts[r].phase = Phase::Closing;
        for c in r + 1..self.accounts.len() {
            if let Some(p) = self.accounts[c].parent
                && self.accounts[p].phase != Phase::Open
                && self.accounts[c].phase == Phase::Open
            {
                self.accounts[c].phase = Phase::Closing;
            }
        }
        Ok(Reply::Ok)
    }

    fn drain(&mut self, r: usize, pending: bool) -> Step {
        let a = &mut self.accounts[r];
        if a.phase != Phase::Closing {
            return Err("wrong_phase");
        }
        a.phase = Phase::Draining;
        a.cleanup = if pending {
            Cleanup::Pending
        } else {
            Cleanup::Untimed
        };
        Ok(Reply::Ok)
    }

    /// K8.
    fn spend_cleanup(&mut self, r: usize, n: u64) -> Step {
        let a = &mut self.accounts[r];
        let (Cleanup::Pending, Some(left)) = (a.cleanup, a.grace) else {
            return Err("wrong_phase");
        };
        if n > left {
            return Err("exhausted");
        }
        a.grace = Some(left - n);
        a.spent[CPU] += n;
        if left == n {
            a.cleanup = Cleanup::Expired;
        }
        Ok(Reply::Ok)
    }

    /// K10.
    fn exit_member(&mut self, r: usize) -> Step {
        let a = &self.accounts[r];
        if a.phase != Phase::Draining || a.cleanup != Cleanup::Pending {
            return Err("wrong_phase");
        }
        let mut leaked = 0;
        for permit in self.permits.iter_mut().filter(|t| t.owner == r && t.live) {
            permit.live = false;
            leaked += 1;
            if self.mutant != Mutant::LeakKeepsEscrow {
                let a = &mut self.accounts[r];
                a.escrow[COST] -= permit.amount;
                a.free[COST] += permit.amount;
            }
        }
        self.accounts[r].cleanup = Cleanup::Finished;
        Ok(Reply::Exited(leaked))
    }

    /// K9 and the cooperative path of §3.3.
    fn finalize(&mut self, r: usize) -> Step {
        let a = &self.accounts[r];
        if a.phase != Phase::Draining {
            return Err("wrong_phase");
        }
        if a.cleanup == Cleanup::Expired && self.mutant != Mutant::ForceInG0 {
            return Err("forced_finalization_required");
        }
        let children = self
            .accounts
            .iter()
            .any(|c| c.parent == Some(r) && c.phase != Phase::Closed);
        let reserved = self.permits.iter().any(|t| t.owner == r && t.live);
        if a.cleanup == Cleanup::Pending || children || reserved {
            return Err("busy");
        }
        self.accounts[r].phase = Phase::Finalizing;
        Ok(Reply::Ok)
    }

    /// K5 and K11.
    fn close(&mut self, r: usize) -> Step {
        let a = self.accounts[r].clone();
        if a.phase != Phase::Finalizing {
            return Err("wrong_phase");
        }
        let p = a.parent.ok_or("denied")?;
        for d in [COST, CPU] {
            let unspent = a.free[d] + if d == CPU { a.grace.unwrap_or(0) } else { 0 };
            let returned = if self.mutant == Mutant::ReturnGrant {
                a.grant[d]
            } else {
                unspent
            };
            self.accounts[p].free[d] += returned;
            self.accounts[p].spent[d] += a.spent[d];
        }
        let c = &mut self.accounts[r];
        c.free = [0, 0];
        c.grace = None;
        c.phase = Phase::Closed;
        self.entries.retain(|_, (owner, _)| *owner != r);
        if self.mutant != Mutant::CloseKeepsObjects {
            for object in self.objects.iter_mut().filter(|o| o.home == r) {
                object.revoked = true;
            }
        }
        Ok(Reply::Ok)
    }

    fn create(&mut self, r: usize, value: u64, label: &str) -> Step {
        self.open(r)?;
        self.objects.push(Object {
            home: r,
            value,
            revoked: false,
        });
        self.entries
            .insert(label.to_owned(), (r, self.objects.len() - 1));
        Ok(Reply::Handle(label.to_owned()))
    }

    /// K11 is the only authority rule: a removed entry is stale, a retired home revokes.
    fn authorize(&self, label: &str) -> Result<usize, &'static str> {
        let &(_, object) = self.entries.get(label).ok_or("stale")?;
        if self.objects[object].revoked {
            return Err("revoked");
        }
        Ok(object)
    }

    /// Moves the entry: the old handle is stale from here on.
    fn transfer(&mut self, label: &str, target: usize, new_label: &str) -> Step {
        let object = self.authorize(label)?;
        self.open(target)?;
        self.entries.remove(label);
        self.entries.insert(new_label.to_owned(), (target, object));
        Ok(Reply::Handle(new_label.to_owned()))
    }

    fn read(&self, label: &str) -> Step {
        let object = self.authorize(label)?;
        Ok(Reply::Value(self.objects[object].value))
    }

    /// K6 and K7 over live regions.
    fn check_invariants(&self) -> Result<(), String> {
        for (r, a) in self.accounts.iter().enumerate() {
            if a.phase == Phase::Closed {
                continue;
            }
            for d in [COST, CPU] {
                let children: u64 = self
                    .accounts
                    .iter()
                    .filter(|c| c.parent == Some(r) && c.phase != Phase::Closed)
                    .map(|c| c.grant[d])
                    .sum();
                let grace = if d == CPU { a.grace.unwrap_or(0) } else { 0 };
                let held = a.free[d] + a.escrow[d] + a.spent[d] + grace + children;
                if held != a.grant[d] {
                    return Err(format!(
                        "kp.budget.conservation: region {r} dim {d} grant {} held {held}",
                        a.grant[d]
                    ));
                }
            }
            if let Some(p) = a.parent {
                let parent = &self.accounts[p];
                if a.ceiling > parent.ceiling || a.deadline > parent.deadline {
                    return Err(format!(
                        "kp.budget.attributes_monotone: region {r} outranks or outlives {p}"
                    ));
                }
            }
        }
        Ok(())
    }
}

struct Line {
    number: usize,
    op: Vec<String>,
    expected: Vec<String>,
}

struct Case {
    name: String,
    rules: Vec<String>,
    lines: Vec<Line>,
}

struct Fixture {
    rules: BTreeSet<String>,
    cases: Vec<Case>,
}

fn parse(text: &str) -> Fixture {
    let mut rules = BTreeSet::new();
    let mut cases: Vec<Case> = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
        let head = words[0].clone();
        match head.as_str() {
            "rules" => {
                assert!(
                    rules.is_empty() && cases.is_empty(),
                    "line {}: one rules line, first",
                    index + 1
                );
                rules.extend(words[1..].iter().cloned());
            }
            "case" => cases.push(Case {
                name: words[1].clone(),
                rules: words[2..].to_vec(),
                lines: Vec::new(),
            }),
            _ => {
                let case = cases
                    .last_mut()
                    .unwrap_or_else(|| panic!("line {}: op before case", index + 1));
                let split = words.iter().position(|w| w == "=>");
                let (op, expected) = match split {
                    Some(at) => (words[..at].to_vec(), words[at + 1..].to_vec()),
                    None => (words, Vec::new()),
                };
                assert!(
                    matches!(op[0].as_str(), "expect" | "root") == expected.is_empty(),
                    "line {}: only root and expect lines omit a result",
                    index + 1
                );
                case.lines.push(Line {
                    number: index + 1,
                    op,
                    expected,
                });
            }
        }
    }
    Fixture { rules, cases }
}

fn number(text: &str) -> u64 {
    if text == "inf" {
        u64::MAX
    } else {
        text.parse()
            .unwrap_or_else(|_| panic!("not a number: {text}"))
    }
}

/// `key=value` arguments; every key must be one the operation accepts.
fn args(words: &[String], allowed: &[&str]) -> BTreeMap<String, u64> {
    words
        .iter()
        .map(|w| {
            let (k, v) = w
                .split_once('=')
                .unwrap_or_else(|| panic!("not key=value: {w}"));
            assert!(allowed.contains(&k), "unexpected argument {k}");
            (k.to_owned(), number(v))
        })
        .collect()
}

fn dim(word: &str) -> usize {
    match word {
        "cost" => COST,
        "cpu" => CPU,
        _ => panic!("unknown dimension {word}"),
    }
}

fn region(word: &str) -> usize {
    word.parse()
        .unwrap_or_else(|_| panic!("not a region: {word}"))
}

fn expected_reply(words: &[String]) -> Step {
    let arg = || {
        words
            .get(1)
            .cloned()
            .unwrap_or_else(|| panic!("result needs an argument: {words:?}"))
    };
    Ok(match words[0].as_str() {
        "ok" => Reply::Ok,
        "child" => Reply::Child(region(&arg())),
        "permit" => Reply::Permit(region(&arg())),
        "exited" => Reply::Exited(region(&arg())),
        "handle" => Reply::Handle(arg()),
        "value" => Reply::Value(number(&arg())),
        "refused" => {
            const CODES: [&str; 7] = [
                "exhausted",
                "closing",
                "busy",
                "wrong_phase",
                "forced_finalization_required",
                "stale",
                "revoked",
            ];
            let code = arg();
            return Err(CODES
                .into_iter()
                .find(|c| *c == code)
                .unwrap_or_else(|| panic!("unknown refusal {code}")));
        }
        other => panic!("unknown result {other}"),
    })
}

fn observed_field(k: &Kernel, r: usize, field: &str) -> u64 {
    let a = &k.accounts[r];
    match field {
        "free.cost" => a.free[COST],
        "free.cpu" => a.free[CPU],
        "spent.cost" => a.spent[COST],
        "spent.cpu" => a.spent[CPU],
        "escrow.cost" => a.escrow[COST],
        "ceiling" => a.ceiling,
        "deadline" => a.deadline,
        _ => panic!("unknown field {field}"),
    }
}

fn phase_name(phase: Phase) -> &'static str {
    match phase {
        Phase::Open => "open",
        Phase::Closing => "closing",
        Phase::Draining => "draining",
        Phase::Finalizing => "finalizing",
        Phase::Closed => "closed",
    }
}

/// Replays one case. `Err` names the first divergence.
fn run(case: &Case, mutant: Mutant) -> Result<usize, String> {
    let mut kernel: Option<Kernel> = None;
    for line in &case.lines {
        let op = &line.op;
        let at = || format!("{} line {}", case.name, line.number);
        if op[0] == "root" {
            let a = args(&op[1..], &["cost", "cpu", "ceiling", "deadline"]);
            kernel = Some(Kernel::root(
                mutant,
                a["cost"],
                a["cpu"],
                a["ceiling"],
                a["deadline"],
            ));
            continue;
        }
        let k = kernel
            .as_mut()
            .ok_or_else(|| format!("{}: op before root", at()))?;
        if op[0] == "expect" {
            let r = region(&op[1]);
            for word in &op[2..] {
                let (field, want) = word
                    .split_once('=')
                    .ok_or_else(|| format!("{}: bad expect", at()))?;
                if field == "phase" {
                    let got = phase_name(k.accounts[r].phase);
                    if got != want {
                        return Err(format!("{}: region {r} phase {got}, expected {want}", at()));
                    }
                } else {
                    let got = observed_field(k, r, field);
                    if got != number(want) {
                        return Err(format!(
                            "{}: region {r} {field} {got}, expected {want}",
                            at()
                        ));
                    }
                }
            }
            continue;
        }
        let observed = match op[0].as_str() {
            "carve" => {
                let a = args(&op[2..], &["cost", "cpu", "grace", "ceiling", "deadline"]);
                let get = |key: &str| a.get(key).copied();
                k.carve(
                    region(&op[1]),
                    [a["cost"], a["cpu"]],
                    get("grace"),
                    get("ceiling").unwrap_or(u64::MAX),
                    get("deadline").unwrap_or(u64::MAX),
                )
            }
            "spend" => k.spend(region(&op[1]), dim(&op[2]), number(&op[3])),
            "reserve" => k.reserve(region(&op[1]), number(&op[2])),
            "cancel" => k.cancel(region(&op[1])),
            "drain" => k.drain(region(&op[1]), false),
            "drain_pending" => k.drain(region(&op[1]), true),
            "spend_cleanup" => k.spend_cleanup(region(&op[1]), number(&op[2])),
            "exit_member" => k.exit_member(region(&op[1])),
            "finalize" => k.finalize(region(&op[1])),
            "close" => k.close(region(&op[1])),
            "create" => {
                let label = line.expected.get(1).cloned().unwrap_or_default();
                k.create(region(&op[1]), number(&op[2]), &label)
            }
            "transfer" => {
                let label = line.expected.get(1).cloned().unwrap_or_default();
                k.transfer(&op[1], region(&op[2]), &label)
            }
            "read" => k.read(&op[1]),
            other => panic!("{}: unknown operation {other}", at()),
        };
        let expected = expected_reply(&line.expected);
        if observed != expected {
            return Err(format!(
                "{}: {} gave {observed:?}, expected {expected:?}",
                at(),
                op.join(" ")
            ));
        }
        k.check_invariants().map_err(|e| format!("{}: {e}", at()))?;
    }
    Ok(case.lines.len())
}

/// The `kp.` identifiers that head a rule in §12 of the semantics.
fn annex_rule_ids() -> BTreeSet<String> {
    let annex = SEMANTICS
        .split_once("## 12. Kernel Profile Annex")
        .expect("semantics has no §12 kernel profile annex")
        .1;
    annex
        .lines()
        .filter(|l| l.starts_with("#### KP-"))
        .map(|l| {
            let id = l
                .split('`')
                .nth(1)
                .unwrap_or_else(|| panic!("rule header without an id: {l}"));
            assert!(
                id.starts_with("kp."),
                "annex id outside the kp. namespace: {id}"
            );
            id.to_owned()
        })
        .collect()
}

#[test]
fn annex_rules_and_fixture_trace_both_ways() {
    let fixture = parse(FIXTURE);
    let annex = annex_rule_ids();
    assert_eq!(annex.len(), 11, "K1-K11");
    assert_eq!(
        fixture.rules, annex,
        "fixture rules line must equal the §12 rule headers"
    );
    let names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, CASES, "missing, extra or reordered cases");
    let mut cited = BTreeSet::new();
    for case in &fixture.cases {
        assert!(!case.rules.is_empty(), "{} cites no rule", case.name);
        for rule in &case.rules {
            assert!(
                annex.contains(rule),
                "{} cites unknown rule {rule}",
                case.name
            );
            cited.insert(rule.clone());
        }
    }
    assert_eq!(cited, annex, "every annex rule needs a case");
}

#[test]
fn fixture_replays_under_the_annex() {
    let fixture = parse(FIXTURE);
    let mut steps = 0;
    for case in &fixture.cases {
        steps += run(case, Mutant::None).unwrap_or_else(|e| panic!("{e}"));
    }
    assert!(steps >= 60, "only {steps} fixture lines ran");
}

#[test]
fn every_seeded_defect_is_caught_by_a_case_citing_its_rule() {
    let fixture = parse(FIXTURE);
    for (mutant, rule) in MUTANTS {
        let catchers: Vec<&str> = fixture
            .cases
            .iter()
            .filter(|c| run(c, mutant).is_err())
            .map(|c| c.name.as_str())
            .collect();
        assert!(!catchers.is_empty(), "{mutant:?} survived every case");
        assert!(
            fixture
                .cases
                .iter()
                .any(|c| catchers.contains(&c.name.as_str()) && c.rules.iter().any(|r| r == rule)),
            "{mutant:?} was caught only by {catchers:?}, none of which cites {rule}"
        );
    }
}

#[test]
fn a_wrong_hand_computed_balance_fails_the_replay() {
    let wrong = FIXTURE.replace(
        "expect 0 free.cost=10 spent.cost=2",
        "expect 0 free.cost=12 spent.cost=0",
    );
    assert_ne!(wrong, FIXTURE, "control edit did not apply");
    let fixture = parse(&wrong);
    let error = run(&fixture.cases[0], Mutant::None).expect_err("a wrong expectation must fail");
    assert!(error.contains("free.cost 10, expected 12"), "{error}");
}

#[test]
fn runtime_facts_the_annex_relies_on() {
    // K3 departs from §1.4: the runtime composes priority by max and deadline by min.
    let combined = Budget::new()
        .with_priority(9)
        .with_deadline(Time::from_secs(70))
        .combine(
            Budget::new()
                .with_priority(4)
                .with_deadline(Time::from_secs(90)),
        );
    assert_eq!(
        combined.priority, 9,
        "§1.4 combine takes the higher priority"
    );
    assert_eq!(combined.deadline, Some(Time::from_secs(70)));

    // K4: a short spend leaves the quota untouched.
    let mut budget = Budget::new().with_cost_quota(3);
    assert!(!budget.consume_cost(4));
    assert_eq!(budget.cost_quota, Some(3));
    assert!(budget.consume_cost(2));
    assert_eq!(budget.cost_quota, Some(1));

    // The runtime's vector envelopes meet per dimension; the kernel carves consumables instead.
    let envelope = CapabilityBudget::new()
        .with_cpu_units(6)
        .with_io_bytes(10)
        .meet(CapabilityBudget::new().with_cpu_units(9).with_io_bytes(4));
    assert_eq!((envelope.cpu_units, envelope.io_bytes), (Some(6), Some(4)));
}
