#!/usr/bin/env bash
# CyberTrace one-command setup for Linux / macOS.
#   ./setup.sh                 first time, or after pulling changes
#   ./setup.sh --skip-tests    faster
#   ./setup.sh --reset-demo    wipe backend/storage and reload the 4 demo complaints
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
BACKEND="$ROOT/backend"
VENV="$BACKEND/.venv"
SKIP_TESTS=0; RESET=0
for a in "$@"; do
  case "$a" in --skip-tests) SKIP_TESTS=1 ;; --reset-demo) RESET=1 ;; *) echo "unknown option $a"; exit 2 ;; esac
done
step() { printf '\n==> %s\n' "$1"; }

step "Finding Python 3.10 or newer"
PY=""
for c in python3.11 python3.12 python3.13 python3.10 python3; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3,10))'; then PY="$c"; break; fi
done
[ -n "$PY" ] || { echo "Python 3.10+ not found; install Python 3.11 and run this again."; exit 1; }
echo "Using $PY ($("$PY" --version))"

if [ ! -x "$VENV/bin/python" ]; then step "Creating the virtual environment in backend/.venv"; "$PY" -m venv "$VENV"; fi
step "Installing packages"
"$VENV/bin/python" -m pip install --quiet --upgrade pip
"$VENV/bin/python" -m pip install --quiet -r "$BACKEND/requirements.txt"

step "Looking for Tesseract OCR"
if command -v tesseract >/dev/null 2>&1; then tesseract --version | head -1
else echo "Tesseract not found; screenshots will be refused until you install it (e.g. sudo apt install tesseract-ocr)."; fi

cd "$BACKEND"
if [ "$RESET" = 1 ] && [ -d storage ]; then step "Removing backend/storage"; chmod -R u+w storage; rm -rf storage; fi
step "Checking this computer"
"$VENV/bin/python" scripts/doctor.py
if [ "$SKIP_TESTS" = 0 ]; then step "Running the tests"; "$VENV/bin/python" -m pytest -q; fi
step "Loading the four demo complaints"
"$VENV/bin/python" scripts/load_demo_case.py

printf '\nSetup complete.\nNext:\n  1. ./run.sh\n  2. Chrome > chrome://extensions > Developer mode > Load unpacked > the extension folder\n  3. Open http://localhost:8000/portal\n'
