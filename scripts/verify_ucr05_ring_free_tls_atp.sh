#!/usr/bin/env bash
set -euo pipefail

# FrankenOS UCR-05 (`asupersync#96`) end-to-end verification through the exported
# public boundary.
#
# Usage:
#   bash scripts/verify_ucr05_ring_free_tls_atp.sh
#   bash scripts/verify_ucr05_ring_free_tls_atp.sh --failing-control

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

FIXTURE_MANIFEST="tests/fixtures/ucr05-tls-core-consumer/Cargo.toml"

if [[ "${1:-}" == "--failing-control" ]]; then
    echo "=== [UCR-05 FAILING CONTROL] Deliberate ring reintroduction check ==="
    TREE_OUT="$(cargo tree --locked --no-default-features --features atp-cli,tls --target all -e normal,build -i ring 2>&1 || true)"
    echo "$TREE_OUT"
    if printf '%s\n' "$TREE_OUT" | grep -q '^ring v'; then
        echo "UCR05_FAILING_CONTROL_DETECTED_RING=true" >&2
        exit 1
    fi
    echo "ERROR: failing control did not detect ring" >&2
    exit 2
fi

echo "=== [UCR-05 1/5] Standalone isolated tls-core consumer (pure-Rust CryptoProvider, 0 ring) ==="
env ${UCR05_CONSUMER_TARGET_DIR:+CARGO_TARGET_DIR="$UCR05_CONSUMER_TARGET_DIR"} \
    cargo run --locked --manifest-path "$FIXTURE_MANIFEST" -p ucr05-net-tls-consumer

echo "=== [UCR-05 2/5] Standalone combined G2 consumer (tls-core + atp-cli + quic + http3, 0 ring) ==="
env ${UCR05_CONSUMER_TARGET_DIR:+CARGO_TARGET_DIR="$UCR05_CONSUMER_TARGET_DIR"} \
    cargo run --locked --manifest-path "$FIXTURE_MANIFEST" -p ucr05-g2-combined-consumer

echo "=== [UCR-05 3/5] Root UCR-05 graph inspection, negative control, and ring-free atp CLI tests ==="
cargo test -p asupersync --locked --no-default-features --features atp-cli --test ucr05_ring_free_tls_atp -- --nocapture

echo "=== [UCR-05 4/5] Ring-free atp binary unit tests (--features atp-cli) ==="
cargo test -p asupersync --locked --no-default-features --features atp-cli --bin atp -- quic_cli_client_config format_quic_tls_config_error --nocapture

echo "=== [UCR-05 5/5] Host CLI usability check with opt-in ring (--features atp-cli,tls-ring) ==="
cargo test -p asupersync --locked --no-default-features --features atp-cli,tls-ring --bin atp -- quic_cli_client_config format_quic_tls_config_error --nocapture

echo "UCR05_E2E_ALL_PASS"
