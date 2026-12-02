#!/usr/bin/env bash
# Start the CyberTrace server on this computer only (127.0.0.1).   ./run.sh [port]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
PORT="${1:-8000}"
PY="$ROOT/backend/.venv/bin/python"
[ -x "$PY" ] || { echo "Not set up yet. Run ./setup.sh first."; exit 1; }
echo "CyberTrace on http://localhost:$PORT/portal (only this computer can reach it). Ctrl+C to stop."
cd "$ROOT/backend"
exec "$PY" -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT"
