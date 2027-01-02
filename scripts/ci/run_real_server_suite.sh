#!/usr/bin/env bash
# Fail-closed runner for ONE real-server integration suite.
#
#   scripts/ci/run_real_server_suite.sh <test-target> [extra cargo args...]
#   scripts/ci/run_real_server_suite.sh lib:<filter> [extra cargo args...]
#
# The second form runs the library's own tests whose names contain the filter.
#
# Examples:
#   REAL_POSTGRES_TESTS=true POSTGRES_URL=postgres://postgres:postgres@localhost:5432/postgres \
#     scripts/ci/run_real_server_suite.sh postgres_real_server --features postgres,mysql
#   REDIS_URL=redis://localhost:6379 scripts/ci/run_real_server_suite.sh lib:test_real_redis
#
# Why this exists: a plain `cargo test` ignores the tests that need a server. A
# lane that only checks cargo's exit code is therefore fail-open: it turns green
# without ever talking to a server. This wrapper runs the ignored tests too.
# Each of them fails without its server and names the setting it misses; those
# are listed at the end. It rejects every outcome that would hide a missing
# server:
#
#   * cargo exit code != 0                       -> fail
#   * no terminal `test result:` line             -> fail (the binary never ran)
#   * `0 passed`                                  -> fail (filtered / empty)
#   * any ignored test                            -> fail (it did not run)
#   * any suite skip marker in the output         -> fail (silent pass)
#
# No suite may print a skip marker any more. One that comes back would do so
# only when output is NOT captured, so `--nocapture` is mandatory here.
#
# Environment:
#   RCH_BIN            command runner (default: ~/.local/bin/rch; CI passes
#                      scripts/rch_ci_fallback.sh so cargo runs on the runner
#                      next to the docker services).
#   CARGO_TARGET_DIR   forwarded; defaults to ${TMPDIR:-/tmp}/rch_target_ci_real_servers.
#   REAL_*_TESTS, NATS_SERVER_BIN
#                      sent along with the command, so a remote worker sees them.
#   *_URL              seen only by a test that runs on this machine. They can
#                      hold a password, so they never become part of a command.
set -euo pipefail

target="${1:?usage: $0 <test-target | lib:FILTER> [extra cargo args...]}"
shift

RCH_BIN="${RCH_BIN:-$HOME/.local/bin/rch}"
if [[ ! -x "$RCH_BIN" ]]; then
    echo "run_real_server_suite: rch is required (RCH_BIN=$RCH_BIN is not executable)" >&2
    exit 1
fi

target_dir="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/rch_target_ci_real_servers}"
log="$(mktemp "${TMPDIR:-/tmp}/real_server_${target}.XXXXXX")" # macOS takes no suffix after the X's

selection=(--test "$target")
if [[ "$target" == lib:?* ]]; then
    selection=(--lib "${target#lib:}")
fi

switches=("CARGO_TARGET_DIR=$target_dir")
while IFS= read -r name; do
    if [[ "$name" == NATS_SERVER_BIN || "$name" =~ ^REAL_[A-Z0-9_]+_TESTS$ ]]; then
        switches+=("$name=${!name}")
    fi
done < <(compgen -e)

set +e
"$RCH_BIN" exec -- env "${switches[@]}" \
    cargo test -p asupersync "$@" "${selection[@]}" -- --include-ignored --nocapture 2>&1 | tee "$log"
rc="${PIPESTATUS[0]}"
set -e

# Markers the suites printed when they decided NOT to talk to a server, until
# asupersync-bi2462.258 (postgres/mysql/nats/jetstream: JSON
# `"event":"test_skipped"`; redis: "skipping Redis E2E test"; kafka:
# "deterministic skip" / "skipped-real-broker"). Fail closed on any of them.
skip_pattern='"event":"test_skipped"|skipping Redis E2E test|deterministic skip because|skipped-real-broker|not set to '"'"'true'"'"''
if grep -qE "$skip_pattern" "$log"; then
    echo "run_real_server_suite: $target skipped instead of running against the real server:" >&2
    grep -nE "$skip_pattern" "$log" | head -n 10 >&2
    exit 1
fi

summary="$(grep -E '^test result: ' "$log" | tail -n 1 || true)"
if [[ -z "$summary" ]]; then
    echo "run_real_server_suite: $target produced no terminal 'test result:' line (cargo exit $rc)" >&2
    exit 1
fi

if [[ "$rc" -ne 0 ]]; then
    echo "run_real_server_suite: $target failed (cargo exit $rc): $summary" >&2
    grep -oE 'this test (needs|asks) .*' "$log" | sort | uniq -c >&2 || true
    exit "$rc"
fi

if [[ "$summary" != *" 0 ignored;"* ]]; then
    echo "run_real_server_suite: $target left tests out: $summary" >&2
    exit 1
fi

passed="$(sed -E 's/^test result: [a-zA-Z]+\. ([0-9]+) passed.*/\1/' <<<"$summary")"
if ! [[ "$passed" =~ ^[0-9]+$ ]] || [[ "$passed" -eq 0 ]]; then
    echo "run_real_server_suite: $target passed zero tests: $summary" >&2
    exit 1
fi

echo "run_real_server_suite: $target OK ($passed passed): $summary"
