#!/bin/bash
# GuidePoint Security — Firewall Tools v1.0
# Starts the tool at http://localhost:8000

set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/backend"

echo ""
echo "============================================"
echo "  GuidePoint Security — Firewall Tools v1.0"
echo "============================================"
echo ""

# Python 3.9+ check
if ! command -v python3 &>/dev/null; then
    echo "ERROR: python3 not found."
    echo "Install Python 3.9 or later from https://python.org and try again."
    exit 1
fi

PY_MINOR=$(python3 -c 'import sys; print(sys.version_info.minor)')
if [ "$PY_MINOR" -lt 9 ]; then
    echo "ERROR: Python 3.9 or later required (found $(python3 --version))."
    exit 1
fi

# Install dependencies on first run
if ! python3 -c "import uvicorn" &>/dev/null 2>&1; then
    echo "First run — installing dependencies (this takes about 30 seconds)..."
    pip3 install -r "$SCRIPT_DIR/requirements.txt" --quiet
    echo "Done."
    echo ""
fi

# Free port 8000 if something is already using it
if lsof -i :8000 &>/dev/null 2>&1; then
    echo "Port 8000 in use — stopping existing process..."
    lsof -ti :8000 | xargs kill -9 2>/dev/null || true
    sleep 1
fi

echo "Starting at http://localhost:8000"
echo "Open that URL in your browser."
echo "Press Ctrl+C to stop."
echo ""

python3 -m uvicorn main:app --host 0.0.0.0 --port 8000
