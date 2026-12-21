#!/usr/bin/env bash
set -euo pipefail

# FrankenOS UCR-04 (`asupersync#95`) end-to-end verification through the exported
# public interfaces of `asupersync` and `franken_kernel`.
#
# Usage:
#   bash scripts/verify_ucr04_unified_cx_budget.sh
#   bash scripts/verify_ucr04_unified_cx_budget.sh --failing-control

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

FIXTURE_MANIFEST="tests/fixtures/ucr04-unified-cx-budget-consumer/Cargo.toml"

if [[ "${1:-}" == "--failing-control" ]]; then
    echo "=== [UCR-04 FAILING CONTROL] Parallel-grant double-spend divergence check ==="
    exec env ${UCR04_CONSUMER_TARGET_DIR:+CARGO_TARGET_DIR="$UCR04_CONSUMER_TARGET_DIR"} \
        cargo run --locked --manifest-path "$FIXTURE_MANIFEST" -- --failing-control
fi

echo "=== [UCR-04 1/3] franken_kernel canonical vocabulary unit tests ==="
cargo test -p franken-kernel --locked -- --nocapture

echo "=== [UCR-04 2/3] Root UCR-04 UnifiedCx & Budget reconciliation integration tests ==="
cargo test -p asupersync --locked --test ucr04_unified_cx_budget -- --nocapture

echo "=== [UCR-04 3/3] Standalone dual-interface consumer fixture (asupersync + franken_kernel) ==="
env ${UCR04_CONSUMER_TARGET_DIR:+CARGO_TARGET_DIR="$UCR04_CONSUMER_TARGET_DIR"} \
    cargo run --locked --manifest-path "$FIXTURE_MANIFEST"

echo "UCR04_E2E_ALL_PASS"
