#!/usr/bin/env bash
# Monthly nation-state/APT "ceiling / honesty" test — LOCAL INSTANCE ONLY, never production.
#
# scripts/attack_sim_phase4.py simulates elite-tier, nation-state-grade tradecraft
# deliberately engineered to slip underneath today's detection thresholds — most of its
# scenarios are EXPECTED to be missed; that's the honest ceiling of what today's defenses
# catch, not a regression. It does NOT gate this project's daily green (see
# scripts/daily_redteam.sh, which runs the real-world commodity/criminal suite instead) —
# a low detection rate never fails this script. It FAILS (exit 1, the reason on the log line,
# and a desktop notification) only when the suite itself breaks — setup, a crashed scenario,
# no parseable result — or a false positive fires, since benign actors must stay safe even
# here. Before 2026-12-31 a crash was logged as "ERR" with exit 0, which is how the Dec 1
# failure went unnoticed. Run monthly (see com.cordon.monthly-redteam-apt.plist) since nation-state-grade
# tradecraft coverage changes slowly — there's no value in re-running this daily.
#
# Isolation: like the daily runner, it starts its own backend on a fresh database
# (scripts/redteam_common.sh) and uses a brand-new, isolated account every run
# (AEGIS_EMAIL/AEGIS_PASSWORD below) instead of a shared one — attack_sim_phase4.py's
# ensure_account() logs in if the account exists, signs up if not, so a never-before-seen
# random email always takes the signup path. No cleanup step is needed for the same reason
# scripts/attack_sim_realworld.py needs none: an account this script never revisits can't
# accumulate the cross-run leftover-evidence contamination documented in
# logs/redteam-daily.log (2026-09-27/09-30). Accepted trade-off: one throwaway account per
# month, never cleaned up — harmless on a local dev SQLite instance.

set -uo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_DIR="$PROJECT_ROOT/backend"
LOG_DIR="$PROJECT_ROOT/logs"
LOG_FILE="$LOG_DIR/redteam-monthly-apt.log"
DATE_STR="$(date +%Y-%m-%d)"
RUNNER_NAME="monthly_redteam_apt"

mkdir -p "$LOG_DIR"
# shellcheck source=scripts/redteam_common.sh
source "$PROJECT_ROOT/scripts/redteam_common.sh"

RUN_ID="$(openssl rand -hex 4 2>/dev/null || date +%s%N | shasum | cut -c1-8)"
export AEGIS_EMAIL="redteam-apt-${RUN_ID}@cordon.local"
export AEGIS_PASSWORD="$(openssl rand -base64 24 2>/dev/null || echo "Monthly-APT-${RUN_ID}-Only!")"

cd "$PROJECT_ROOT" || redteam_fail "could not cd into project root ($PROJECT_ROOT)"

[ -f "$BACKEND_DIR/.venv/bin/activate" ] || redteam_fail "no venv at backend/.venv — run: cd backend && python3.11 -m venv .venv && pip install -e '.[dev]'"
# shellcheck disable=SC1091
source "$BACKEND_DIR/.venv/bin/activate"

redteam_start_backend

echo "[monthly_redteam_apt] running attack_sim_phase4.py (nation-state/APT ceiling test)..."
python3 "$PROJECT_ROOT/scripts/attack_sim_phase4.py" --base-url "$BASE_URL" --pace 0 --no-prompt \
    >"$TMP_DIR/phase4.log" 2>&1
PHASE4_EXIT=$?
tail -n 30 "$TMP_DIR/phase4.log"

parse_rate() {
    grep -oE 'Detection rate: [0-9]+/[0-9]+' "$1" | head -1 | grep -oE '[0-9]+/[0-9]+'
}
parse_fp() {
    grep -oE 'False positives: [0-9]+' "$1" | head -1 | grep -oE '[0-9]+'
}

RATE="$(parse_rate "$TMP_DIR/phase4.log")"
FP="$(parse_fp "$TMP_DIR/phase4.log")"; FP="${FP:-0}"

# A low rate against elite tradecraft is the expected ceiling and never fails the run.
REASONS=()
if [ -z "$RATE" ]; then
    REASONS+=("phase4 suite errored (exit=$PHASE4_EXIT): $(redteam_error_summary "$TMP_DIR/phase4.log")")
    echo "[monthly_redteam_apt] ERROR: attack_sim_phase4.py failed (exit=$PHASE4_EXIT); full output:" >&2
    cat "$TMP_DIR/phase4.log" >&2
    redteam_dump_backend_errors
fi
if [ "$FP" -gt 0 ]; then
    REASONS+=("$FP false positive(s): benign actors must stay safe even here")
fi

LOG_LINE="${DATE_STR} | ceiling-test (non-gating on rate) | phase4-apt ${RATE:-ERR} | false-positives: ${FP}"
if [ "${#REASONS[@]}" -gt 0 ]; then
    REASON_TEXT="$(IFS=';'; echo "${REASONS[*]}" | sed 's/;/; /g')"
    LOG_LINE="${LOG_LINE} | FAIL: ${REASON_TEXT}"
fi

echo "$LOG_LINE" >>"$LOG_FILE"
echo "[monthly_redteam_apt] $LOG_LINE"

if [ "${#REASONS[@]}" -gt 0 ]; then
    echo "[monthly_redteam_apt] FAIL: ${REASON_TEXT}" >&2
    redteam_notify "monthly APT: ${REASON_TEXT}"
    exit 1
fi
echo "[monthly_redteam_apt] PASS (completed; detection rate is informational)"
exit 0
