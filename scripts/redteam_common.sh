# Shared by daily_redteam.sh and monthly_redteam_apt.sh. Source it, don't run it.
#
# Why the runners start their own backend on a throwaway database:
# From 2026-11-09 to 2026-12-31 every scheduled run failed. The runners reused whatever
# answered on localhost:8000, which ran against backend/aegis.db. On SQLite the app's
# lifespan only calls create_all(), which creates missing tables but never adds columns to
# existing ones. Each model change since then (Case.sender_ip_info on 2026-11-08 first,
# then 37 more columns) left that file further behind. The attack suites got a 500, or a
# 400 naming the missing column, and the log only said "ERR".
#
# Every run now gets:
#   - its own backend, on its own port, never one that is already running;
#   - a fresh SQLite file plus raw-email/report/detonation dirs, all under a temp dir that
#     is deleted on exit, so the schema always matches the code being tested and the dev
#     database is never touched;
#   - the rest of the config from backend/.env exactly as before (real env vars win over
#     .env; see app/core/config.py).
#
# Expects these to be set by the caller: PROJECT_ROOT, BACKEND_DIR, RUNNER_NAME.

REDTEAM_PORT="${REDTEAM_PORT:-8765}"
BASE_URL="http://127.0.0.1:${REDTEAM_PORT}"
HEALTH_URL="$BASE_URL/health"

TMP_DIR="$(mktemp -d)"
BACKEND_PID=""

redteam_cleanup() {
    if [ -n "$BACKEND_PID" ] && kill -0 "$BACKEND_PID" 2>/dev/null; then
        kill "$BACKEND_PID" 2>/dev/null
        wait "$BACKEND_PID" 2>/dev/null
    fi
    rm -rf "$TMP_DIR"
}
trap redteam_cleanup EXIT

# A desktop notification for a failed scheduled run, so a broken runner can't go unnoticed
# for weeks again. Best effort: macOS only, silent if osascript is missing.
redteam_notify() {
    local message="${1//\"/\'}"
    if command -v osascript >/dev/null 2>&1; then
        osascript -e "display notification \"${message:0:200}\" with title \"Cordon red-team: FAIL\"" >/dev/null 2>&1 || true
    fi
}

# Collapses a failure into one short line for the dated log: the first [ERROR] the attack
# script printed, else the last line of a Python traceback, else the last non-empty line.
redteam_error_summary() {
    local file="$1" line
    line="$(grep -m1 -E '^\[ERROR\]' "$file")"
    if [ -z "$line" ] && grep -q '^Traceback' "$file"; then
        line="$(grep -E '^[A-Za-z_.]+(Error|Exception)' "$file" | tail -n 1)"
    fi
    if [ -z "$line" ]; then
        line="$(grep -v '^[[:space:]]*$' "$file" | tail -n 1)"
    fi
    printf '%s' "$line" | tr -s '[:space:]' ' ' | tr '|' '/' | cut -c1-300
}

redteam_fail() {
    echo "[$RUNNER_NAME] ERROR: $*" >&2
    redteam_notify "$RUNNER_NAME: $*"
    exit 1
}

redteam_start_backend() {
    if curl -s -o /dev/null "$HEALTH_URL" 2>/dev/null; then
        redteam_fail "port $REDTEAM_PORT is already in use; set REDTEAM_PORT to a free port"
    fi

    mkdir -p "$TMP_DIR/data"
    echo "[$RUNNER_NAME] starting an isolated backend on $BASE_URL (fresh SQLite in $TMP_DIR)..."
    (
        cd "$BACKEND_DIR" || exit 1
        export DATABASE_URL="sqlite:///$TMP_DIR/redteam.db"
        export RAW_EMAIL_STORAGE_DIR="$TMP_DIR/data/raw_emails"
        export AUDIT_REPORT_STORAGE_DIR="$TMP_DIR/data/audit_reports"
        export DETONATION_STORAGE_DIR="$TMP_DIR/data/detonation"
        exec uvicorn app.main:app --host 127.0.0.1 --port "$REDTEAM_PORT"
    ) >"$TMP_DIR/backend.log" 2>&1 &
    BACKEND_PID=$!

    local ready=0
    for _ in $(seq 1 60); do
        if curl -sf "$HEALTH_URL" >/dev/null 2>&1; then
            ready=1
            break
        fi
        kill -0 "$BACKEND_PID" 2>/dev/null || break
        sleep 1
    done
    if [ "$ready" != "1" ]; then
        echo "[$RUNNER_NAME] backend failed to become healthy within 60s; last log lines:" >&2
        tail -n 40 "$TMP_DIR/backend.log" >&2
        redteam_fail "isolated backend did not respond on $HEALTH_URL"
    fi
    echo "[$RUNNER_NAME] backend healthy at $BASE_URL"
}

# Prints the backend's own traceback when an attack script failed, since the API only
# returns a generic "Internal server error." for a 500.
redteam_dump_backend_errors() {
    if grep -q 'Traceback' "$TMP_DIR/backend.log" 2>/dev/null; then
        echo "[$RUNNER_NAME] backend traceback(s):" >&2
        grep -A 40 'Traceback' "$TMP_DIR/backend.log" | tail -n 60 >&2
    fi
}
