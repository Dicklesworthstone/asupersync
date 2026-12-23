# doctor_asupersync FrankenSuite Export Contract

This document defines the deterministic export contract for bead
`asupersync-2b4jj.5.3`.

## Command

```bash
asupersync --format json doctor franken-export \
  --fixture-id baseline_failure_path \
  --out-dir target/e2e-results/doctor_frankensuite_export/artifacts
```

Optional report-file mode:

```bash
asupersync --format json doctor franken-export \
  --report path/to/core_report.json \
  --out-dir target/e2e-results/doctor_frankensuite_export/artifacts
```

`--report` takes a bare core report (`doctor-core-report-v1` or `-v2`) or the JSON that
`asupersync doctor report` prints (`doctor-cli-report-v1`, with the core report in `report`).
Without `--report` the command exports built-in examples.

## Output Schema (`doctor-frankensuite-export-v1`)

`data_source` is `fixture`, and human output starts with a line that says the same, when the
exported reports are built-in examples: without `--report`, or when the file holds the output of
`doctor report` for a fixture. Otherwise the field is absent. The exported ledger and decision
files have fixed schemas and carry no such field.

Required top-level fields:

- `schema_version` (`doctor-frankensuite-export-v1`)
- `source_schema_version` (`doctor-core-report-v1`, or `doctor-core-report-v2` for such a report)
- `export_root`
- `exports` (non-empty array)
- `rerun_commands` (array, at least 2 commands)

Required `exports[*]` fields:

- `fixture_id`
- `report_id`
- `trace_id`
- `evidence_jsonl`
- `decision_json`
- `evidence_count`
- `decision_count`
- `validation_status` (`valid`)

## Artifact Semantics

- `evidence_jsonl`: newline-delimited serialized `franken_evidence::EvidenceLedger`.
- `decision_json`: deterministic JSON array of `franken_decision::DecisionAuditEntry`.
- Export order is stable:
  - evidence records sorted by `evidence_id`
  - decision records sorted by `finding_id`
- Evidence entries follow the outcome class of the evidence:

  | Outcome class | Action | Posterior (good, bad) |
  |---|---|---|
  | `success` | `promote` | 0.88, 0.12 |
  | `failed` | `hold` | 0.15, 0.85 |
  | `cancelled`, `not_stated` | `hold` | 0.55, 0.45 |

- The time of every entry (`ts` in evidence, `ts_unix_ms` in decisions) is the report's
  `provenance.generated_at` in milliseconds since 1970.
- Identifier derivation uses stable hashing (`stable_u128`) for deterministic
  `TraceId` and `DecisionId` synthesis.

## Validation and Failure Behavior

- Input core reports are validated with `validate_core_diagnostics_report(...)`.
- Unsupported report schema versions fail closed.
- Malformed JSON report payloads fail closed.
- A `provenance.generated_at` that is not RFC 3339, or lies before 1970, fails closed.
- Artifact write failures fail closed with path-attributed CLI errors.

## E2E Coverage

Deterministic end-to-end validation:

```bash
bash scripts/test_doctor_frankensuite_export_e2e.sh
```

This suite verifies:

- repeat-run deterministic command output
- artifact count/path integrity
- parseable evidence/decision artifact payloads
- repeat-run deterministic artifact file contents

## Cross-System Integration Assertions (`asupersync-2b4jj.5.5`)

`scripts/test_doctor_frankensuite_export_e2e.sh` also validates the
cross-system integration boundary with doctor report exports:

1. `doctor-frankensuite-export-v1.source_schema_version` must remain
   `doctor-core-report-v1` for the built-in examples.
2. `doctor-report-export-v1.core_schema_version` must equal the Franken export
   source schema version.
3. Cross-system mismatch fixture exports must retain collaboration channels
   `["agent_mail", "beads", "frankensuite"]`.
4. Mismatch diagnostics metadata must remain explicit
   (`has_mismatch_diagnostics == true`) for the mismatch fixture.
5. Both report-export and franken-export rerun command lists must retain
   `doctor report-contract` replay hints.

These assertions are deterministic and are intended to hard-fail CI when
boundary contracts drift.
