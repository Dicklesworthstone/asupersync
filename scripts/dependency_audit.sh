#!/usr/bin/env bash
# ATP Dependency Audit: no external QUIC stack and no Tokio runtime below the ATP core.
#
# The dependency graph decides, not a search for words in the sources: this crate has modules
# of its own named h3 and quic. The graph comes from scripts/detect_forbidden_quic_deps.sh.
#
# Usage: scripts/dependency_audit.sh [--atp-core-only | --check-quic-deps]
#   --atp-core-only     leave out the notes about all crates in Cargo.lock and the unsafe code
#   --check-quic-deps   check the dependency graph only

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
SCOPE=all

while [[ $# -gt 0 ]]; do
    case "$1" in
        --atp-core-only) SCOPE=core ;;
        --check-quic-deps) SCOPE=graph ;;
        --help)
            sed -n '2,/^$/s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
    shift
done

AUDIT_LOG="${PROJECT_ROOT}/artifacts/dependency_audit_$(date +%Y%m%d_%H%M%S).log"
mkdir -p "${PROJECT_ROOT}/artifacts"
{
    echo "ATP Dependency Audit - $(date)"
    echo "======================================="
} > "$AUDIT_LOG"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

PASSED=0
VIOLATIONS=0
WARNINGS=0

log_violation() {
    echo -e "${RED}VIOLATION:${NC} $1" | tee -a "$AUDIT_LOG"
    VIOLATIONS=$((VIOLATIONS + 1))
}

log_warning() {
    echo -e "${YELLOW}WARNING:${NC} $1" | tee -a "$AUDIT_LOG"
    WARNINGS=$((WARNINGS + 1))
}

log_success() {
    echo -e "${GREEN}PASS:${NC} $1" | tee -a "$AUDIT_LOG"
    PASSED=$((PASSED + 1))
}

cd "$PROJECT_ROOT"

check_dependency_graph() {
    local output code=0 profile
    echo "Checking the dependency graph..." | tee -a "$AUDIT_LOG"
    output="$("$SCRIPT_DIR/detect_forbidden_quic_deps.sh" --audit-only 2>&1)" || code=$?
    printf '%s\n' "$output" >> "$AUDIT_LOG"
    while IFS= read -r profile; do
        log_success "No external QUIC stack and no forbidden runtime in the profile ${profile}"
    done < <(printf '%s\n' "$output" | sed -n $'s/\x1b\\[[0-9;]*m//g; s/^ *✓ No violations found for //p')
    case "$code" in
        0) ;;
        1)
            while IFS= read -r profile; do
                log_violation "$profile"
            done < <(printf '%s\n' "$output" | sed -n $'s/\x1b\\[[0-9;]*m//g; s/^VIOLATION: //p')
            # The exit code counts even when no line names a crate.
            [[ "$VIOLATIONS" -gt 0 ]] || log_violation "the dependency graph holds a forbidden crate"
            ;;
        *) log_violation "the dependency graph could not be read (exit code ${code}), see ${AUDIT_LOG}" ;;
    esac
}

# Tokio may be a test dependency, but the sources of the ATP core do not use its runtime.
# src/atp/benchmark is not core: only the opt-in feature benchmark-adapters compiles it.
check_core_sources() {
    local dir found=""
    echo "Checking the sources of the ATP core..." | tee -a "$AUDIT_LOG"
    for dir in src/net/atp src/atp; do
        if [[ ! -d "$dir" ]]; then
            log_violation "the folder ${dir} of the ATP core does not exist"
            continue
        fi
        found+="$(grep -rlE --include='*.rs' '\btokio::(runtime|spawn|task|net|time|sync|io|fs|process|signal)\b' "$dir" |
            grep -v '^src/atp/benchmark/' || true) "
    done
    if [[ -n "${found// /}" ]]; then
        log_violation "The ATP core uses the Tokio runtime in: ${found//$'\n'/ }"
    else
        log_success "The sources of the ATP core do not use the Tokio runtime"
    fi
}

# Nothing here fails the audit: other checks own these questions.
note_all_dependencies() {
    local crate unsafe_files
    echo "Notes about all crates and the unsafe code..." | tee -a "$AUDIT_LOG"
    while IFS= read -r crate; do
        case "$crate" in
            tokio | async-std | smol | futures-executor)
                log_warning "Cargo.lock holds the runtime ${crate}; the dependency graph above shows that production does not use it"
                ;;
            openssl | rustls | native-tls)
                log_warning "Cargo.lock holds the TLS crate ${crate}; verify that it does not bypass ATP's own checks"
                ;;
        esac
    done < <(sed -n 's/^name = "\(.*\)"/\1/p' Cargo.lock | sort -u)
    unsafe_files="$(grep -rlE --include='*.rs' '\b(unsafe|transmute|from_raw|uninitialized)\b' src || true)"
    printf 'Files with unsafe code or its words:\n%s\n' "$unsafe_files" >> "$AUDIT_LOG"
    log_warning "$(printf '%s' "$unsafe_files" | grep -c '') files name unsafe code; artifacts/unsafe_boundary_ledger_v1.json reviews it"
}

check_dependency_graph
if [[ "$SCOPE" != graph ]]; then
    check_core_sources
fi
if [[ "$SCOPE" == all ]]; then
    note_all_dependencies
fi

{
    echo ""
    echo "======================================="
    echo "AUDIT SUMMARY"
    echo "======================================="
    echo "Passed: $PASSED"
    echo "Violations: $VIOLATIONS"
    echo "Warnings: $WARNINGS"
} | tee -a "$AUDIT_LOG"
echo "Full audit log: $AUDIT_LOG"
if [[ $VIOLATIONS -eq 0 && $PASSED -gt 0 ]]; then
    echo -e "${GREEN}DEPENDENCY AUDIT PASSED${NC}"
    exit 0
fi
echo -e "${RED}DEPENDENCY AUDIT FAILED${NC}"
exit 1
