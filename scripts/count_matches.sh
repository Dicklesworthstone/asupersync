# shellcheck shell=bash
# Sourced by the scripts that count lines in a log.
#
# count_matches [grep options] PATTERN [FILE]
#
# Prints how many lines match, always as exactly one number. `grep -c` prints 0
# and exits 1 when nothing matches, so `$(grep -c ... || echo 0)` yields the two
# lines "0" and "0". That broke the JSON of a run without a failed test, and
# stopped `$((...))` with a syntax error. A file that does not exist counts as 0.
count_matches() {
    local count
    count="$(grep -c "$@" 2>/dev/null)" || true
    printf '%s\n' "${count:-0}"
}
