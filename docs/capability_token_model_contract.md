# Capability Token Model Contract

Bead: `asupersync-1508v.7.4`

## Purpose

This contract defines the distributed capability token model for Asupersync: attenuated delegation, expiry, caveats, revocation, auditability, and interop with the existing local capability boundary. Local-only operation remains the default baseline.

## Contract Artifacts

1. Canonical artifact: `artifacts/capability_token_model_v1.json`
2. Smoke runner: `scripts/run_capability_token_model_smoke.sh`
3. Invariant suite: `tests/capability_token_model_contract.rs`

## Token Structure

Tokens carry explicit authority grants:

| Field | Description |
|-------|-------------|
| token_id | Unique identifier |
| issuer_id | Who issued this token |
| subject_id | Who this token authorizes |
| capabilities | Set of CAP-* grants |
| caveats | Restrictions (seam, time, rate, single-use) |
| expiry_epoch | When the token expires |
| attenuation_depth | How many delegations deep |
| parent_token_id | Parent token (null for root) |

## Capability Hierarchy

```
CAP-ADMIN
  -> CAP-PROMOTE, CAP-ROLLBACK, CAP-DECIDE, CAP-OBSERVE
CAP-PROMOTE
  -> CAP-DECIDE, CAP-OBSERVE
CAP-DECIDE
  -> CAP-OBSERVE
CAP-ROLLBACK
  -> CAP-OBSERVE
CAP-OBSERVE
  -> (leaf)
```

## Attenuation Rules

1. **ATT-MONOTONIC**: Child capabilities subset of parent
2. **ATT-EXPIRY**: Child expiry <= parent expiry
3. **ATT-DEPTH**: Every child has one caveat more than its parent, and a token has at most 64 caveats
4. **ATT-CAVEAT-UNION**: Child inherits all parent caveats
5. **ATT-NO-AMPLIFICATION**: No operation produces excess authority

## Revocation

`RevocationSet` (`src/cx/macaroon/revocation.rs`) names the revoked tokens. These ask it:
`MacaroonToken::verify_unrevoked_for_identifier`, `Cx::verify_unrevoked_capability`, and the spawns of
a runtime that was built `with_spawn_revocations`. The older verification functions do not.

- **REV-EXPLICIT**: The issuer revokes a token by its `replay_key`, a hash of its identifier and
  signature. Children of one parent with equal caveats are one token; a delegation id tells them apart.
- **REV-CASCADE**: Parent revocation cascades to descendants. A verification computes the signature of
  every ancestor on its way, and asks the set for each of them.
- **REV-EXPIRY**: A token expires at the earliest of its `TimeBefore` caveats. Only then may its
  revocation be forgotten. Revoked tokens that never expire are limited in number, or such tokens are
  refused altogether.
- Where the token is revoked there is no grace period: a verification that starts after `revoke` has
  returned refuses it. One that runs at the same time answers for the moment of its last step.
- Other processes learn of it by a signed epoch. Until that arrives they still accept the token, but no
  longer than the `max_age` of their set. After that they refuse every token. An epoch with an equal or
  lower number or a wrong signature changes nothing.
- Revocation stops new work. A task that was admitted before goes on until its region is cancelled.

## Threat Model

| Scenario | Mitigation |
|----------|-----------|
| TM-AMPLIFICATION | Monotonic attenuation enforced at mint |
| TM-REPLAY | `MaxUses` caveat; the verifier counts uses per `replay_key` |
| TM-STALE-REVOCATION | No grace at the issuer; elsewhere refusal after `max_age` |
| TM-DEPTH-ESCAPE | Checked when a caveat is added, when a token is decoded, and with revocations |

## Validation

```bash
rch exec -- env CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 RUSTFLAGS='-C debuginfo=0' CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_capability_token_model cargo test -p asupersync --test capability_token_model_contract --features test-internals -- --nocapture
```

## Cross-References

- `artifacts/capability_token_model_v1.json`
- `src/runtime/kernel.rs` -- ControllerRegistry, controller registration
- `artifacts/runtime_kernel_snapshot_contract_v1.json` -- Snapshot schema
