#!/usr/bin/env bash
# Daily red-team regression runner — LOCAL INSTANCE ONLY, never production.
#
# Order: start an isolated local backend on a fresh database (scripts/redteam_common.sh
# explains why it never reuses one) -> run the security test suite -> run the real-world
# commodity/criminal attack suite (scripts/attack_sim_realworld.py) against it -> append one
# dated line to logs/redteam-daily.log. The run is a FAIL (exit 1, the reason on the log
# line, and a desktop notification) if security tests failed, the attack suite errored, the
# detection rate dropped versus the last run that produced one, or any false positive fired
# (the suite's hard bar is ZERO false positives, not just a rate). Synthetic data only.
#
# No shared demo account and no cleanup step here (unlike the old phase1-5 runner this
# replaced): attack_sim_realworld.py creates its own brand-new, isolated account every run and
# never reuses one. That's a structural fix, not a convenience — the account-rotation history
# above this comment in earlier revisions of this file documents two real regressions
# (2026-09-27, 2026-09-30) caused by a shared account's leftover Events (append-only; see
# app/api/routes/events.py) getting "rediscovered" into spurious incidents once an old
# incident covering them was deleted by the since-removed cleanup step. An account this
# script never deletes anything from, and never revisits, cannot hit that path. See
# scripts/attack_sim_realworld.py's module docstring for the full isolation rationale and the
# accepted trade-off (one throwaway account per day, never cleaned up — harmless on a local
# dev SQLite instance).
#
# The nation-state/APT simulation (scripts/attack_sim_phase4.py) is intentionally NOT part of
# this daily run — see scripts/monthly_redteam_apt.sh for that "ceiling/honesty" test, which
# runs monthly and logs to its own file without gating this daily green.
#
# scripts/attack_sim_realworld.py enforces its own ALLOWED_HOSTS guard and refuses to run
# against anything but localhost/127.0.0.1/::1 or an explicitly allowlisted staging host —
# BASE_URL is always 127.0.0.1 here (redteam_common.sh) as a second, independent safeguard.

set -uo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$PROJECT_ROOT/backend"
LOG_DIR="$PROJECT_ROOT/logs"
LOG_FILE="$LOG_DIR/redteam-daily.log"
DATE_STR="$(date +%Y-%m-%d)"
RUNNER_NAME="daily_redteam"

mkdir -p "$LOG_DIR"
# shellcheck source=scripts/redteam_common.sh
source "$PROJECT_ROOT/scripts/redteam_common.sh"

cd "$PROJECT_ROOT" || redteam_fail "could not cd into project root ($PROJECT_ROOT)"

[ -f "$BACKEND_DIR/.venv/bin/activate" ] || redteam_fail "no venv at backend/.venv — run: cd backend && python3.11 -m venv .venv && pip install -e '.[dev]'"
# shellcheck disable=SC1091
source "$BACKEND_DIR/.venv/bin/activate"

# --- 1. Isolated backend on a fresh database ---
redteam_start_backend

# --- 2. Security test suite (in-memory DB per test via conftest; independent of step 1) ---
echo "[daily_redteam] running security test suite..."
SECURITY_RESULT="PASS"
if ! ( cd "$BACKEND_DIR" && pytest tests/security/ -q ) >"$TMP_DIR/security.log" 2>&1; then
    SECURITY_RESULT="FAIL"
fi
tail -n 20 "$TMP_DIR/security.log"

# --- 3. Real-world commodity/criminal attack suite (its own isolated account) ---
echo "[daily_redteam] running attack_sim_realworld.py..."
python3 "$PROJECT_ROOT/scripts/attack_sim_realworld.py" --base-url "$BASE_URL" --pace 0 --no-prompt \
    >"$TMP_DIR/realworld.log" 2>&1
REALWORLD_EXIT=$?
tail -n 25 "$TMP_DIR/realworld.log"

parse_rate() {
    grep -oE 'Detection rate: [0-9]+/[0-9]+' "$1" | head -1 | grep -oE '[0-9]+/[0-9]+'
}
parse_fp() {
    grep -oE 'False positives: [0-9]+' "$1" | head -1 | grep -oE '[0-9]+'
}

RATE="$(parse_rate "$TMP_DIR/realworld.log")"
FP="$(parse_fp "$TMP_DIR/realworld.log")"; FP="${FP:-0}"

# --- 4. Verdict: every reason this run failed, in one place ---
REASONS=()
if [ "$SECURITY_RESULT" != "PASS" ]; then
    REASONS+=("security tests failed: $(grep -E '[0-9]+ (failed|error)' "$TMP_DIR/security.log" | tail -n 1 | tr -s ' ')")
fi
# No rate means the suite never finished; a non-zero exit with a rate is only its own
# false-positive signal, counted below.
if [ -z "$RATE" ]; then
    REASONS+=("realworld suite errored (exit=$REALWORLD_EXIT): $(redteam_error_summary "$TMP_DIR/realworld.log")")
    echo "[daily_redteam] ERROR: attack_sim_realworld.py failed (exit=$REALWORLD_EXIT); full output:" >&2
    cat "$TMP_DIR/realworld.log" >&2
    redteam_dump_backend_errors
fi
if [ "$FP" -gt 0 ]; then
    REASONS+=("$FP false positive(s)")
fi

# Compare against the last run that actually produced a rate, so an ERR line in between
# can't hide a later drop.
if [ -n "$RATE" ] && [ -f "$LOG_FILE" ]; then
    PREV="$(grep -oE "realworld [0-9]+/[0-9]+" "$LOG_FILE" | tail -n 1 | grep -oE '[0-9]+/[0-9]+' | cut -d/ -f1)"
    CUR="${RATE%%/*}"
    if [ -n "$PREV" ] && [ "$CUR" -lt "$PREV" ]; then
        REASONS+=("detection rate dropped from $PREV to $CUR")
    fi
fi

LOG_LINE="${DATE_STR} | security-tests: ${SECURITY_RESULT} | realworld ${RATE:-ERR} | false-positives: ${FP}"
if [ "${#REASONS[@]}" -gt 0 ]; then
    REASON_TEXT="$(IFS=';'; echo "${REASONS[*]}" | sed 's/;/; /g')"
    LOG_LINE="*** REGRESSION *** ${LOG_LINE} | FAIL: ${REASON_TEXT}"
fi

echo "$LOG_LINE" >>"$LOG_FILE"
echo "[daily_redteam] $LOG_LINE"

if [ "${#REASONS[@]}" -gt 0 ]; then
    echo "[daily_redteam] FAIL: ${REASON_TEXT}" >&2
    redteam_notify "daily: ${REASON_TEXT}"
    exit 1
fi
echo "[daily_redteam] PASS"
exit 0
