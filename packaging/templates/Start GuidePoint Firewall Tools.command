#!/bin/bash
# Double-click launcher for macOS Finder.
#
# The actual GuidePoint-Firewall-Tools executable built by PyInstaller
# isn't double-clickable from Finder on its own (Finder doesn't run bare
# Unix executables) and macOS Gatekeeper blocks unsigned/unnotarized
# binaries on first run. This .command wrapper is double-clickable
# (Terminal.app registers for .command files) and gives first-run
# Gatekeeper instructions if needed.
cd "$(dirname "$0")"

if [ ! -x "./GuidePoint-Firewall-Tools" ]; then
    echo "ERROR: GuidePoint-Firewall-Tools executable not found next to this script."
    echo "Make sure you extracted the ENTIRE zip, not just this file."
    read -n 1 -s -r -p "Press any key to close..."
    exit 1
fi

./GuidePoint-Firewall-Tools
echo ""
read -n 1 -s -r -p "Press any key to close this window..."
