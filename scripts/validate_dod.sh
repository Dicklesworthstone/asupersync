#!/usr/bin/env bash
# ATP Definition of Done: is there evidence for each part of ATP?
#
# This looks for tests, scripts and proof commands and says what is absent. It does not run
# them: that a bead may be closed follows from the terminal result of its own tests.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
source "${SCRIPT_DIR}/count_matches.sh"
DOD_LOG="${PROJECT_ROOT}/artifacts/dod_validation_$(date +%Y%m%d_%H%M%S).log"
DOD_REPORT="${PROJECT_ROOT}/artifacts/dod_compliance_report.json"
MANIFEST=docs/ATP_PROOF_LANE_MANIFEST.md

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# DoD enforcement tracking
DOD_VIOLATIONS=0
DOD_WARNINGS=0
DOD_PASSED=0

log_violation() {
    echo -e "${RED}VIOLATION:${NC} $1" | tee -a "$DOD_LOG"
    DOD_VIOLATIONS=$((DOD_VIOLATIONS + 1))
}

log_warning() {
    echo -e "${YELLOW}WARNING:${NC} $1" | tee -a "$DOD_LOG"
    DOD_WARNINGS=$((DOD_WARNINGS + 1))
}

log_pass() {
    echo -e "${GREEN}PASS:${NC} $1" | tee -a "$DOD_LOG"
    DOD_PASSED=$((DOD_PASSED + 1))
}

log_info() {
    echo -e "${BLUE}INFO:${NC} $1" | tee -a "$DOD_LOG"
}

# The files and folders of each part of ATP. One that does not exist is a violation: a part
# that moved would otherwise be checked nowhere.
declare -A ATP_SURFACES=(
    ["native_quic"]="src/net/quic_native"
    ["atp_protocol"]="src/net/atp/protocol"
    ["object_graph"]="src/atp/object.rs src/atp/manifest.rs"
    ["disk_journal"]="src/atp/journal"
    ["scheduler"]="src/runtime/scheduler"
    ["raptorq_repair"]="src/raptorq"
    ["path_graph"]="src/atp/path.rs src/net/atp/path"
    ["atpd"]="src/bin/atpd.rs src/bin/atpd_live"
    ["cli_sdk"]="src/cli src/atp/sdk src/net/atp/sdk"
    ["mailbox_swarm"]="src/atp/mailbox src/atp/swarm"
    ["adapters"]="src/atp/adapter"
    ["lab_bench"]="src/lab benches"
    ["release_governance"]="scripts"
)

# The function that looks for each kind of evidence; "none" where this script has no check.
declare -A EVIDENCE_CATEGORIES=(
    ["unit_tests"]=check_all_surfaces
    ["property_tests"]=none
    ["integration_tests"]=check_all_surfaces
    ["lab_tests"]=none
    ["e2e_scripts"]=check_e2e_scripts
    ["structured_logs"]=check_structured_logs
    ["failure_bundles"]=check_failure_bundles
    ["dependency_audit"]=check_dependencies
    ["proof_commands"]=check_proof_commands
    ["platform_coverage"]=none
)

check_surface() {
    local surface="$1" path tests=""
    for path in ${ATP_SURFACES[$surface]}; do
        if [[ ! -e "$path" ]]; then
            log_violation "$surface: $path does not exist"
        elif [[ "$surface" == release_governance ]]; then
            tests+="$(find "$path" -name 'test_*.sh')"
        else
            tests+="$(grep -rlE --include='*.rs' '#\[(cfg\(test\)|test)\]|criterion_main!' "$path" || true)"
        fi
    done
    if [[ -n "$tests" ]]; then
        log_pass "$surface has tests"
    else
        log_violation "$surface has no tests (required for implementation beads)"
    fi
    if [[ -z "$(find tests -name "*${surface}*" -o -name "*${surface//_/-}*")" ]]; then
        log_warning "$surface has no integration test with its name"
    fi
}

check_all_surfaces() {
    local surface
    for surface in "${!ATP_SURFACES[@]}"; do
        check_surface "$surface"
    done
}

check_e2e_scripts() {
    local count
    count="$(find scripts -name '*e2e*.sh' | grep -c .)" || true
    if [[ "$count" -gt 0 ]]; then
        log_pass "$count end-to-end scripts"
    else
        log_violation "No end-to-end script in scripts/"
    fi
}

check_structured_logs() {
    if grep -rqE --include='*.rs' '\btracing::' src; then
        log_pass "Structured logging through the tracing crate"
    else
        log_violation "No structured logging (tracing crate required)"
    fi
}

check_failure_bundles() {
    if grep -rqE --include='*.rs' '\bstruct [A-Za-z]*(Crashpack|Replay)' src; then
        log_pass "Failures leave a crashpack or a replay"
    else
        log_violation "No type for a crashpack or a replay"
    fi
}

# Every test, benchmark and script in a command of the manifest exists. A lane that the
# manifest itself calls missing is a known gap.
check_proof_commands() {
    local line kind name path commands=0
    if [[ ! -f "$MANIFEST" ]]; then
        log_violation "$MANIFEST does not exist"
        return
    fi
    while IFS= read -r line; do
        commands=$((commands + 1))
        if [[ "$line" == *"**Command**: missing"* ]]; then
            log_warning "A lane of $MANIFEST has no command: ${line#*: }"
            continue
        fi
        while read -r kind name; do
            case "$kind" in
                --test) path="tests/${name}.rs" ;;
                --bench) path="benches/${name}.rs" ;;
                *) path="$kind" ;;
            esac
            if [[ -f "$path" ]]; then
                log_pass "$path of a proof lane exists"
            else
                log_violation "$path does not exist, but a proof lane of $MANIFEST names it"
            fi
        done < <(grep -oE -- '--(test|bench) [A-Za-z0-9_-]+|scripts/[A-Za-z0-9_/.-]+\.(sh|py)' <<< "$line" || true)
    done < <(grep -F '**Command**:' "$MANIFEST" || true)
    if [[ "$commands" -eq 0 ]]; then
        log_violation "$MANIFEST has no commands"
    fi
}

check_dependencies() {
    if "$SCRIPT_DIR/dependency_audit.sh" --atp-core-only >> "$DOD_LOG" 2>&1; then
        log_pass "No external QUIC stack and no Tokio runtime below the ATP core"
    else
        log_violation "scripts/dependency_audit.sh --atp-core-only failed, see $DOD_LOG"
    fi
}

# Hints for a reader. They decide nothing.
note_open_ends() {
    local count
    count="$(grep -rlE --include='*.rs' 'TODO|FIXME|unimplemented!' src | grep -c .)" || true
    log_info "$count files in src/ hold TODO, FIXME or unimplemented!"
    if ! command -v cargo-tarpaulin >/dev/null 2>&1 && ! command -v grcov >/dev/null 2>&1; then
        log_info "No tool for code coverage is installed (tarpaulin, grcov)"
    fi
}

# write_report STATUS SCOPE
write_report() {
    jq -n --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg status "$1" --arg scope "$2" \
        --arg commit "$(git -C "$PROJECT_ROOT" rev-parse HEAD 2>/dev/null || echo 'N/A')" \
        --arg surfaces "$(for surface in "${!ATP_SURFACES[@]}"; do echo "$surface=${ATP_SURFACES[$surface]}"; done)" \
        --argjson passed "$DOD_PASSED" --argjson warnings "$DOD_WARNINGS" --argjson violations "$DOD_VIOLATIONS" '{
            dod_validation: {timestamp: $timestamp, git_commit: $commit, scope: $scope,
                validation_results: {passed: $passed, warnings: $warnings, violations: $violations}},
            atp_surfaces: ($surfaces | split("\n") | map(split("=") | {(.[0]): .[1]}) | add),
            compliance_status: $status}' > "$DOD_REPORT"
    log_info "Report: $DOD_REPORT"
}

usage() {
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Looks for the evidence that the ATP Definition of Done asks for. It does not run tests."
    echo ""
    echo "Options:"
    echo "  --surface SURFACE     Check one part of ATP only"
    echo "  --evidence CATEGORY   Check one kind of evidence only"
    echo "  --strict              Treat warnings as violations"
    echo "  --report-only         Write a report that says NOT_VALIDATED, check nothing"
    echo "  --help                Show this help message"
    echo ""
    echo "Exit code: 0 without a violation, 1 with one, 2 for an option or a check that does not exist."
    echo ""
    echo "ATP Surfaces:"
    printf '  %s\n' "${!ATP_SURFACES[@]}" | sort
    echo ""
    echo "Evidence Categories:"
    for category in "${!EVIDENCE_CATEGORIES[@]}"; do
        if [[ "${EVIDENCE_CATEGORIES[$category]}" == none ]]; then
            echo "  $category (no check exists)"
        else
            echo "  $category"
        fi
    done | sort
}

# Parse command line options
SPECIFIC_SURFACE=""
SPECIFIC_EVIDENCE=""
STRICT_MODE=false
REPORT_ONLY=false

while [[ $# -gt 0 ]]; do
    case $1 in
        --surface)
            SPECIFIC_SURFACE="${2:-}"
            if [[ -z "$SPECIFIC_SURFACE" || -z "${ATP_SURFACES[$SPECIFIC_SURFACE]:-}" ]]; then
                echo "Unknown ATP surface: ${SPECIFIC_SURFACE:-none given}" >&2
                exit 2
            fi
            shift 2
            ;;
        --evidence)
            SPECIFIC_EVIDENCE="${2:-}"
            if [[ -z "$SPECIFIC_EVIDENCE" || "${EVIDENCE_CATEGORIES[$SPECIFIC_EVIDENCE]:-none}" == none ]]; then
                echo "No check for the evidence: ${SPECIFIC_EVIDENCE:-none given}" >&2
                exit 2
            fi
            shift 2
            ;;
        --strict)
            STRICT_MODE=true
            shift
            ;;
        --report-only)
            REPORT_ONLY=true
            shift
            ;;
        --help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

main() {
    local scope=all status
    cd "$PROJECT_ROOT"
    mkdir -p artifacts
    {
        echo "ATP Definition of Done Validation - $(date)"
        echo "================================================"
        echo "Working Directory: $PROJECT_ROOT"
        echo "Git Commit: $(git rev-parse HEAD 2>/dev/null || echo 'N/A')"
        echo ""
    } > "$DOD_LOG"

    echo "ATP Definition of Done Validation"
    echo "================================="

    if [[ "$REPORT_ONLY" == "true" ]]; then
        write_report NOT_VALIDATED none
        echo "NOT VALIDATED: --report-only checks nothing"
        exit 0
    fi

    if [[ -n "$SPECIFIC_SURFACE" || -n "$SPECIFIC_EVIDENCE" ]]; then
        scope="only ${SPECIFIC_SURFACE:+surface $SPECIFIC_SURFACE }${SPECIFIC_EVIDENCE:+evidence $SPECIFIC_EVIDENCE}"
        if [[ -n "$SPECIFIC_SURFACE" ]]; then
            check_surface "$SPECIFIC_SURFACE"
        fi
        if [[ -n "$SPECIFIC_EVIDENCE" ]]; then
            "${EVIDENCE_CATEGORIES[$SPECIFIC_EVIDENCE]}"
        fi
    else
        check_all_surfaces
        check_e2e_scripts
        check_structured_logs
        check_failure_bundles
        check_proof_commands
        check_dependencies
        note_open_ends
    fi

    # Apply strict mode
    if [[ "$STRICT_MODE" == "true" ]]; then
        DOD_VIOLATIONS=$((DOD_VIOLATIONS + DOD_WARNINGS))
        DOD_WARNINGS=0
    fi

    status=NO_VIOLATION_FOUND
    if [[ $DOD_VIOLATIONS -gt 0 ]]; then
        status=NON_COMPLIANT
    elif [[ $DOD_PASSED -eq 0 ]]; then
        status=NOT_VALIDATED
    fi
    write_report "$status" "$scope"

    # Final summary
    echo ""
    echo "================================="
    echo "DoD VALIDATION SUMMARY"
    echo "================================="
    {
        echo "Scope: $scope"
        echo "Passed: $DOD_PASSED"
        echo "Warnings: $DOD_WARNINGS"
        echo "Violations: $DOD_VIOLATIONS"
        echo "Validation completed: $(date)"
    } | tee -a "$DOD_LOG"
    echo ""
    echo -e "${BLUE}Full validation log: $DOD_LOG${NC}"

    if [[ "$status" == NO_VIOLATION_FOUND ]]; then
        echo -e "${GREEN}ATP DEFINITION OF DONE: NO VIOLATION FOUND${NC}"
        echo "The evidence exists. Whether it passes is for the tests and scripts/atp_enhanced_release_gates.sh to say."
        exit 0
    fi
    echo -e "${RED}ATP DEFINITION OF DONE: ${status}${NC}"
    echo "Address the $DOD_VIOLATIONS violations before closing implementation beads."
    exit 1
}

# Execute main function
main "$@"
