#!/usr/bin/env bash
set -euo pipefail

# FrankenOS UCR-19 end-to-end verification script through the exported public boundary.
# Runs:
#   1. Standalone reproducible consumer binary (`tests/fixtures/ucr19-runtime-raptorq-consumer`)
#      using only public `asupersync` runtime + built-in `asupersync::raptorq` APIs.
#   2. UCR-19 graph-admission + negative-control test suite (`tests/ucr19_runtime_raptorq_source_selection.rs`).

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

FIXTURE_MANIFEST="tests/fixtures/ucr19-runtime-raptorq-consumer/Cargo.toml"

echo "=== [UCR-19 1/2] Standalone reproducible consumer fixture (public API) ==="
cargo run --locked --manifest-path "$FIXTURE_MANIFEST"

echo "=== [UCR-19 2/2] UCR-19 graph-admission & negative-control test suite ==="
cargo test -p asupersync --locked --test ucr19_runtime_raptorq_source_selection -- --nocapture
