#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FIXTURE_DIR="${ROOT}/tests/fixtures/ucr01-host-worker-pump-consumer"
TARGET_TRIPLE="$(rustc -vV | awk '/^host:/ { print $2 }')"
REVISION="$(git -C "${ROOT}" rev-parse --short HEAD 2>/dev/null || echo unknown)"

if command -v sha256sum >/dev/null 2>&1; then
    FIXTURE_DIGEST="$(sha256sum "${FIXTURE_DIR}/Cargo.toml" "${FIXTURE_DIR}/src/main.rs" | sha256sum | awk '{print $1}')"
else
    FIXTURE_DIGEST="$(shasum -a 256 "${FIXTURE_DIR}/Cargo.toml" "${FIXTURE_DIR}/src/main.rs" | shasum -a 256 | awk '{print $1}')"
fi

echo "==> UCR-01 Verification (revision=${REVISION}, target=${TARGET_TRIPLE}, fixture_sha256=${FIXTURE_DIGEST})"

echo "==> [1/5] Focused native host pump integration suite (tests/runtime_host_pump.rs)"
cargo test --locked --manifest-path "${ROOT}/Cargo.toml" -p asupersync --test runtime_host_pump

echo "==> [2/5] Focused UCR-01 public-API host-hooks & pump suite (tests/ucr01_runtime_host_hooks_worker_pump.rs)"
cargo test --locked --manifest-path "${ROOT}/Cargo.toml" -p asupersync --test ucr01_runtime_host_hooks_worker_pump

echo "==> [3/5] Runnable native host loop example (examples/native_host_loop.rs)"
cargo run --locked --manifest-path "${ROOT}/Cargo.toml" -p asupersync --example native_host_loop

echo "==> [4/5] Standalone locked public-API consumer (normal mode + independent JSON expectation check)"
CONSUMER_OUT="$(cargo run --locked --manifest-path "${FIXTURE_DIR}/Cargo.toml")"
echo "${CONSUMER_OUT}"

python3 - "${CONSUMER_OUT}" <<'PY'
import json, sys

raw = sys.argv[1].strip().splitlines()[-1]
obs = json.loads(raw)
expected = {
    "status": "ok",
    "host_services_kind": "native-caller-driven",
    "worker_ownership": "HostCallerDriven",
    "ambient_executor_absent": True,
    "virtual_clock_after_advance_ns": 12_500_000_000,
    "initial_progress_outcome": "Progressed",
    "idle_after_advance_outcome": "Idle",
    "idle_wakes_delta": 0,
    "single_step_outcome": "BudgetExhausted",
    "single_step_count": 1,
    "ok_completions": 1,
    "cancel_completions": 1,
    "stale_events_emitted": 1,
    "late_event_outcome": "Idle",
    "late_event_wakes_delta": 0,
    "quiescent_after_drain": True,
    "post_shutdown_refused": True,
    "shutdown_completed": True,
}
for k, v in expected.items():
    if obs.get(k) != v:
        print(f"FIRST_DIVERGENCE: key={k} expected={v!r} observed={obs.get(k)!r}", file=sys.stderr)
        sys.exit(1)
if obs.get("completion_wakes_delta", 0) < 1:
    print(f"FIRST_DIVERGENCE: completion_wakes_delta expected>=1 observed={obs.get('completion_wakes_delta')!r}", file=sys.stderr)
    sys.exit(1)
print("INDEPENDENT_EXPECTATION_CHECK_PASS")
PY

echo "==> [5/5] Standalone consumer negative control (--failing-control must exit nonzero with FIRST_DIVERGENCE)"
set +e
NEG_OUT="$(cargo run --locked --manifest-path "${FIXTURE_DIR}/Cargo.toml" -- --failing-control 2>&1)"
NEG_RC=$?
set -e
echo "${NEG_OUT}"
if [[ "${NEG_RC}" -eq 0 ]]; then
    echo "ERROR: --failing-control unexpectedly exited 0" >&2
    exit 1
fi
if ! grep -q "FIRST_DIVERGENCE:" <<<"${NEG_OUT}"; then
    echo "ERROR: --failing-control did not emit FIRST_DIVERGENCE" >&2
    exit 1
fi

echo "UCR01_E2E_ALL_PASS revision=${REVISION} target=${TARGET_TRIPLE} fixture_sha256=${FIXTURE_DIGEST}"
