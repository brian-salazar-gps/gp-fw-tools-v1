#!/bin/bash
# GuidePoint Security — Firewall Assessment Tool (standalone)
# Starts the Assessment Tool only, at http://localhost:8001

set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR/backend"

echo ""
echo "================================================"
echo "  GuidePoint Security — Firewall Assessment Tool"
echo "================================================"
echo ""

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

if ! python3 -c "import uvicorn" &>/dev/null 2>&1; then
    echo "First run — installing dependencies (this takes about 30 seconds)..."
    pip3 install -r "$SCRIPT_DIR/requirements.txt" --quiet
    echo "Done."
    echo ""
fi

if lsof -i :8001 &>/dev/null 2>&1; then
    echo "Port 8001 in use — stopping existing process..."
    lsof -ti :8001 | xargs kill -9 2>/dev/null || true
    sleep 1
fi

echo "Starting at http://localhost:8001"
echo "Open that URL in your browser."
echo "Press Ctrl+C to stop."
echo ""

python3 -m uvicorn main_assessment:app --host 0.0.0.0 --port 8001
