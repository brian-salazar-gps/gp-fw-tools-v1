#!/bin/bash
# Assembles a distributable zip from an already-built packaging/dist/
# output. Run build-mac.sh (or build-windows.ps1 on Windows) FIRST.
#
# Usage: ./make-release-zip.sh <mac|windows>

set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLATFORM="$1"

if [ "$PLATFORM" != "mac" ] && [ "$PLATFORM" != "windows" ]; then
    echo "Usage: $0 <mac|windows>"
    exit 1
fi

DIST_DIR="$SCRIPT_DIR/dist/GuidePoint-Firewall-Tools"
if [ ! -d "$DIST_DIR" ]; then
    echo "ERROR: $DIST_DIR not found. Run build-mac.sh or build-windows.ps1 first."
    exit 1
fi

VERSION="v1.0"
ARCH="$(uname -m 2>/dev/null || echo unknown)"
if [ "$PLATFORM" = "mac" ]; then
    STAGE_NAME="GuidePoint-Firewall-Tools-${VERSION}-macOS-${ARCH}"
else
    STAGE_NAME="GuidePoint-Firewall-Tools-${VERSION}-Windows"
fi

STAGE_DIR="$SCRIPT_DIR/release/$STAGE_NAME"
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

cp -R "$DIST_DIR/." "$STAGE_DIR/"

if [ "$PLATFORM" = "mac" ]; then
    cp "$SCRIPT_DIR/templates/Start GuidePoint Firewall Tools.command" "$STAGE_DIR/"
    chmod +x "$STAGE_DIR/Start GuidePoint Firewall Tools.command"
    chmod +x "$STAGE_DIR/GuidePoint-Firewall-Tools"
    cp "$SCRIPT_DIR/DISTRIBUTION_README.md" "$STAGE_DIR/README.md"
else
    cp "$SCRIPT_DIR/templates/Start GuidePoint Firewall Tools.bat" "$STAGE_DIR/"
    cp "$SCRIPT_DIR/DISTRIBUTION_README.md" "$STAGE_DIR/README.md"
fi

mkdir -p "$SCRIPT_DIR/release"
ZIP_PATH="$SCRIPT_DIR/release/${STAGE_NAME}.zip"
rm -f "$ZIP_PATH"
(cd "$SCRIPT_DIR/release" && zip -rq "$(basename "$ZIP_PATH")" "$STAGE_NAME")

echo "Created: $ZIP_PATH"
du -sh "$ZIP_PATH"
