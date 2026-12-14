# ASUP-E901 - Config Invalid

## Symptom

`[ASUP-E901]` means runtime or build configuration failed deterministic
validation.

## Probable Causes

- A numeric bound is internally inconsistent.
- A feature combination violates the supported proof-lane envelope.
- A checked named rate-limiter lookup requested an incompatible effective
  policy for a name that already owns a budget.

## Fix

- Normalize dependent values before constructing runtime state.
- Map the failed claim to the proof-lane manifest before changing docs.
- For `RateLimitPolicyConflict`, compare its `existing` and `requested` policies.
  Reuse the existing policy or choose a distinct budget name. A conflict leaves
  the existing quota, queued work, metrics, and reserved permits unchanged.
  Removing and recreating a name creates an independent budget; existing
  handles and permits continue to belong to the removed limiter.

## Example

If `min_threads` exceeds `max_threads`, normalize the pair before creating the
blocking-pool configuration.

The central `Error` display for `ErrorKind::ConfigError` starts with:

```text
[ASUP-E901] ConfigError
```

`RateLimiterRegistry::try_get_or_create_with` reports the same code when, for
example, a name registered with `FixedWindow` is requested with `TokenBucket`.
The error contains both effective policies. The older `get_or_create_with`
method preserves first-registration-wins behavior; use the checked method when
configuration mismatches must be rejected.

## Related

- `ASUP-E007`
- `ASUP-E403`
