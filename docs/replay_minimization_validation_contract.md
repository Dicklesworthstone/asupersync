# Replay Minimization, Counterexample Quality, and Distributed Inconsistency Debugging Contract

Bead: `asupersync-1508v.6.6`

## Purpose

This contract validates that the trace-intelligence pipeline (canonicalization, minimization, DPOR, geodesic normalization) produces correct, smaller, and more useful counterexamples without sacrificing replay determinism. Every validation scenario must demonstrate equivalence preservation, size reduction, and structured diagnostic output.

## Contract Artifacts

1. Canonical artifact: `artifacts/replay_minimization_validation_contract_v1.json`
2. Comparator-smoke runner: `scripts/run_replay_minimization_validation_smoke.sh`
3. Invariant suite: `tests/replay_minimization_validation_contract.rs`

## Validation Dimensions

### Dimension 1: Replay Equivalence After Canonicalization

Canonical (Foata normal form) traces must be replay-equivalent to originals:

- Fingerprint stability: same events yield same fingerprint across runs
- Layer ordering: Foata layers respect the independence relation
- Round-trip: canonicalize then linearize produces a valid linear extension

Owner: `src/trace/canonicalize.rs`

### Dimension 2: Minimization Quality

Delta-debugging and scenario-level minimization must produce strictly smaller traces:

- Hierarchical pruning: region subtrees are removed before fine-grained ddmin
- Minimality: every event in the result is necessary (removing any one loses the failure)
- Budget compliance: minimization respects `max_evaluations` cap

Owner: `src/trace/delta_debug.rs`, `src/trace/minimizer.rs`

### Scenario Fault-List Minimization

`frankenlab minimize <scenario.yaml>` looks for a smaller fault list that fails
in the same way. Participants, lab, network, cancellation and oracles stay as
they are. `TraceMinimizer` searches over the positions of the faults, and every
candidate is a fresh run of `ScenarioRunner`.

What counts as the same failure is its *signature*: the sorted names of
everything that failed, from `ScenarioRunner::failure_signature`. Names carry
no times, ids or counts, which may differ between two runs of one failure.

1. The full scenario runs twice. Both runs must fail with one signature.
2. A candidate counts only if its signature is equal to that one. A list that
   fails in another way does not count, nor does one that keeps only one of two
   failures.
3. The smallest list runs twice more. Only then does the report say
   `verified_still_failing`; otherwise the command ends with an error.

The report names the signature, the seed, the schedule hash, the number of
runs, and every candidate with its verdict. `--scenario-out FILE` saves the
smaller scenario to a new file that `frankenlab run` reads.

`--max-replays N` bounds the candidates; the first run and the two that confirm
the result come on top. When it is used up, the report has
`budget_exhausted: true` and the smallest list confirmed so far. `--timeout N`
caps the virtual scheduler steps of each run and is not a wall-clock timer; a
smaller `lab.max_steps` in the scenario wins. The same input and limits give the
same report.

This is an equivalence-class search over the ordered fault schedule rather than
raw YAML text. For trace-level reducers the same rule applies at the Foata class
boundary: shrink representatives of the trace equivalence class
`M(Sigma,I) = Sigma* / equiv_I`, then linearize only after independence has been
accounted for. That avoids spending budget on permutations that differ only by
commuting independent events.

### Failure Packages

A package is a folder with a failure and what it takes to run it again.
`frankenlab package` writes one:

```bash
frankenlab package failing.yaml --out failure            # optional: --seed N
frankenlab package failing.yaml --out failure --schedule failing.schedule
frankenlab package crashpack.json --out failure
frankenlab minimize failure/package.json
```

`package.json` is an `IncidentReplayPackage` with one more key,
`failure_signature`; readers of the plain type ignore it. Sources lie beside it
and are bound by `content_hash`, the SHA-256 of the file. A scenario has the
kind `repro_notes`, a saved schedule `trace_log`, a crashpack `crash_pack`. The
scenario must fail when it is packaged, and existing files are never
overwritten.

`frankenlab minimize package.json` replays the package inside its own process.
It reads each source from the folder of the package, checks its hash, and takes
it for a scenario or a saved schedule if it parses as one, whatever its kind
says. The recorded seed counts. A package with a schedule gets that
schedule shrunk, any other one its faults. `result` is one of:

| `result` | Meaning | Exit |
|----------|---------|------|
| `verified_still_failing` | The recorded failure came back, and two fresh runs confirmed the smaller one | 0 |
| `not_reproduced` | A source ran, but passed or failed in another way; `detail` names both results | not 0 |
| `evidence_retained_not_executed` | Nothing in the package can run in the lab; `detail` and `sources` say why | not 0 |

Without `failure_signature` the failure of the first replay counts as the
original, and `detail` says so.

The recorded command is printed and never run. A crashpack names its program
only by such a command, so a package made from one is always
`evidence_retained_not_executed`.

Sources and feature flags: `minimize_incident_replay_package` may drop sources
that no replay needed, and only after a confirmed replay; its report is in
`outcome`. Feature flags are all kept, since the replay used those of the
running binary. `missing_feature_flags` lists recorded ones that this binary was
built without.

The library function `minimize_incident_replay_package` runs nothing itself. It
trusts the caller that the oracle it is given is `stable`.

### Dimension 3: Geodesic Normalization Correctness

Normalized traces must be valid linear extensions with reduced switch cost:

- Validity: normalized schedule respects happens-before
- Optimality: switch count is less than or equal to the original
- Fallback soundness: every fallback tier produces a valid result

Owner: `src/trace/geodesic.rs`

### Dimension 4: Race Detection Soundness

DPOR race analysis must be sound (no false negatives on known racing traces):

- Independent events: events on different resources are correctly independent
- Dependent events: events on the same resource with conflicting access are detected
- Coverage: race report includes all racing event pairs

Owner: `src/trace/dpor.rs`

### Dimension 5: Crash Pack Integrity

Crash packs must be self-contained, deterministic, and replayable:

- Schema version stability
- Fingerprint matches canonical trace fingerprint
- Replay command is well-formed and references the correct seed/config

Owner: `src/trace/crashpack.rs`

### Dimension 6: Divergence Diagnostics Quality

Divergence reports must pinpoint the exact failure location with context:

- First-violation isolation: correct event index
- Affected entity analysis: tasks and regions are identified
- Context window: surrounding events are included
- Structured output: JSON-serializable for CI

Owner: `src/trace/divergence.rs`

## Equivalence Invariants

1. `canonicalize(events)` preserves the set of events (no drops, no duplicates)
2. `trace_fingerprint(events) == trace_fingerprint(events)` (deterministic)
3. `normalize_trace(events, config)` returns `events.len()` events
4. `trace_switch_cost(normalized) <= trace_switch_cost(original)`
5. `detect_races(independent_events).is_race_free()` for truly independent events
6. Crash pack fingerprint matches `trace_fingerprint` of the same events

## Structured Logging Contract

Validation logs MUST include:

- `dimension`: Which validation dimension is being tested
- `trace_length`: Number of events in the test trace
- `canonical_fingerprint`: Foata fingerprint of the trace
- `switch_count_before`: Switch cost before normalization
- `switch_count_after`: Switch cost after normalization
- `minimization_ratio`: Ratio of minimized to original trace length
- `race_count`: Number of races detected
- `algorithm`: Algorithm used (geodesic tier, minimizer variant)

## Comparator-Smoke Runner

Canonical runner: `scripts/run_replay_minimization_validation_smoke.sh`

The runner reads `artifacts/replay_minimization_validation_contract_v1.json`, supports deterministic dry-run or execute modes, and emits:

1. Per-scenario manifests with schema `replay-minimization-validation-smoke-bundle-v1`
2. Aggregate run report with schema `replay-minimization-validation-smoke-run-report-v1`

Examples:

```bash
# List scenarios
bash ./scripts/run_replay_minimization_validation_smoke.sh --list

# Dry-run one scenario
bash ./scripts/run_replay_minimization_validation_smoke.sh --scenario AA06-VALID-CANONICALIZATION --dry-run

# Execute one scenario
bash ./scripts/run_replay_minimization_validation_smoke.sh --scenario AA06-VALID-CANONICALIZATION --execute
```

## Validation

Focused invariant test command (routed through `rch`):

```bash
rch exec -- env CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=/tmp/rch-codex-aa063 cargo test --test replay_minimization_validation_contract -- --nocapture
```

Invariant coverage locks:

1. Doc section and cross-reference stability
2. Artifact schema/version invariants
3. Validation dimension catalog completeness
4. Canonicalization equivalence (fingerprint determinism, event preservation)
5. Normalization correctness (valid extension, switch cost reduction)
6. Race detection soundness (independent = no race, dependent = race)
7. Crash pack schema and fingerprint stability
8. Divergence report structure and context quality
9. Smoke command `rch` routing and report schema stability

## Cross-References

- `src/trace/canonicalize.rs` -- Foata canonicalization
- `src/trace/delta_debug.rs` -- Hierarchical delta debugging
- `src/trace/minimizer.rs` -- Scenario-level minimization
- `src/trace/geodesic.rs` -- Geodesic normalization
- `src/trace/dpor.rs` -- DPOR race detection
- `src/trace/crashpack.rs` -- Crash pack format
- `src/trace/divergence.rs` -- Divergence diagnostics
- `src/trace/replayer.rs` -- Trace replayer
- `src/trace/event_structure.rs` -- Trace poset
- `src/trace/independence.rs` -- Independence relation
- `artifacts/replay_minimization_validation_contract_v1.json`
- `scripts/run_replay_minimization_validation_smoke.sh`
- `tests/replay_minimization_validation_contract.rs`
- `docs/cost_capped_exploration_contract.md`
