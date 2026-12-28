#!/usr/bin/env sh
set -eu
MONITOR_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(dirname "$MONITOR_ROOT")"
PYTHON="$MONITOR_ROOT/.venv/bin/python"
if [ ! -x "$PYTHON" ]; then
    echo "Create demo-monitor/.venv and install backend/requirements-dev.txt before starting." >&2
    exit 1
fi
PYTHONPATH="$REPO_ROOT/project2/src:$MONITOR_ROOT${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONPATH
APP_MODE="${APP_MODE:-local}"
export APP_MODE
PORT="${DRO_PORT:-8000}"
if [ "${1:-}" = "--production" ]; then
    if [ ! -f "$MONITOR_ROOT/frontend/dist/index.html" ]; then
        echo "Build the frontend with npm --prefix demo-monitor/frontend run build first." >&2
        exit 1
    fi
    exec "$PYTHON" -B -m uvicorn app:app --app-dir "$REPO_ROOT" --host 127.0.0.1 --port "$PORT"
fi
exec "$PYTHON" -B -m uvicorn backend.api:app --app-dir "$MONITOR_ROOT" --host 127.0.0.1 --port "$PORT" --reload
