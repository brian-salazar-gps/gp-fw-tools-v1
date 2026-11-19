#!/bin/bash
# Builds the standalone macOS executable (no Python required to run it).
#
# Run this on a Mac. Produces an architecture-specific build matching
# whatever Mac you build on — Apple Silicon (M1/M2/M3/M4) and Intel Macs
# are NOT interchangeable. If your team has both, build once on each
# architecture and distribute both zips (see packaging/README.md).

set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VENV_DIR="$SCRIPT_DIR/.build-venv"

echo "== GuidePoint Firewall Tools — macOS standalone build =="
echo "Building for: $(uname -m)"
echo ""

if ! command -v python3 &>/dev/null; then
    echo "ERROR: python3 not found. Install Python 3.9+ from https://python.org first."
    exit 1
fi

echo "-- Creating clean build venv --"
rm -rf "$VENV_DIR"
python3 -m venv "$VENV_DIR"
source "$VENV_DIR/bin/activate"

echo "-- Installing dependencies --"
pip install --quiet --upgrade pip
pip install --quiet -r "$REPO_ROOT/requirements.txt" pyinstaller

echo "-- Running PyInstaller --"
pyinstaller --clean -y \
    --distpath "$SCRIPT_DIR/dist" \
    --workpath "$SCRIPT_DIR/build" \
    "$SCRIPT_DIR/gp-fw-tools.spec"

deactivate

echo ""
echo "== Build complete =="
echo "Output: $SCRIPT_DIR/dist/GuidePoint-Firewall-Tools/"
echo ""
echo "Next step: run packaging/make-release-zip.sh to produce a distributable zip."
