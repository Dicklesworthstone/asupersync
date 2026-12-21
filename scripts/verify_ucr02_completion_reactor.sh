#!/usr/bin/env bash
set -euo pipefail

# UCR-02 (`asupersync-fos-ucr-02-jhq`) reproducible verification script.
# Tests:
#   1. Default cross-platform HostCompletionReactor + CallerDrivenHostServices pump integration
#   2. Real Linux kernel IoUringCompletionReactor (`--features io-uring`) with zero blocking threads
#   3. Standalone locked consumer using only public exports (+ negative `--failing-control`)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "=== 1. Formatting & Clippy ==="
rustfmt --edition 2024 --unstable-features --skip-children --check \
  src/runtime/reactor/completion.rs \
  src/runtime/reactor/mod.rs \
  src/runtime/mod.rs \
  tests/ucr02_completion_reactor.rs \
  tests/fixtures/ucr02-completion-reactor-consumer/src/main.rs
echo "UCR02_RUSTFMT_PASS"

echo "=== 2. Default Features Integration Suite ==="
cargo test --locked --test ucr02_completion_reactor
echo "UCR02_DEFAULT_SUITE_PASS"

echo "=== 3. Linux io-uring Kernel Completion Reactor Suite ==="
if [ "$(uname -s)" = "Linux" ]; then
  cargo test --locked --features io-uring --test ucr02_completion_reactor
  echo "UCR02_IO_URING_SUITE_PASS"
else
  echo "UCR02_IO_URING_SUITE_UNRUN (non-Linux host)"
fi

echo "=== 4. Standalone Public-Interface Consumer & Negative Control ==="
CONSUMER_MANIFEST="$REPO_ROOT/tests/fixtures/ucr02-completion-reactor-consumer/Cargo.toml"
cargo run --manifest-path "$CONSUMER_MANIFEST"
if cargo run --manifest-path "$CONSUMER_MANIFEST" -- --failing-control >/dev/null 2>&1; then
  echo "FAIL: --failing-control unexpectedly succeeded"
  exit 1
fi
echo "UCR02_NEGATIVE_CONTROL_FAIL_EXPECTED=ok"
echo "UCR02_E2E_ALL_PASS"
