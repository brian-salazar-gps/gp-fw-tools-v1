"""
Standalone launcher for the frozen (PyInstaller) build.

This is the actual entry point built into the distributable executable.
It is NOT used when running from source via start.sh — those invoke
`uvicorn main:app` directly. This wrapper exists only so PyInstaller has a
plain Python script to freeze, and so double-clicking the built
executable (with no terminal args) does something sensible: start the
server, open the browser, and keep running until Ctrl+C / window close.

Kept deliberately thin — all real app logic stays in main.py / api/ so
behavior is identical between the "run from source" and "run frozen exe"
paths.
"""
import multiprocessing
import os
import sys
import threading
import time
import webbrowser

import uvicorn
# When frozen by PyInstaller, sys._MEIPASS points at the unpacked bundle
# dir; otherwise fall back to this file's own directory (running from
# source inside backend/).
BASE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

HOST = "127.0.0.1"
PORT = int(os.environ.get("GP_FW_TOOLS_PORT", "8000"))


def _open_browser():
    time.sleep(1.5)
    try:
        webbrowser.open(f"http://{HOST}:{PORT}")
    except Exception:
        pass  # best-effort only — the user can still open the URL manually


def main():
    print("")
    print("============================================")
    print("  GuidePoint Security — Firewall Tools v1.0")
    print("============================================")
    print("")
    print(f"Starting at http://{HOST}:{PORT}")
    print("Your browser should open automatically. If not, open that URL manually.")
    print("Close this window (or press Ctrl+C) to stop the tool.")
    print("")

    threading.Thread(target=_open_browser, daemon=True).start()

    from main import app  # local import: needs BASE_DIR on sys.path first
    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")


if __name__ == "__main__":
    # Required for frozen (PyInstaller) builds: multiprocessing re-execs
    # this same binary for helper processes (e.g. the resource_tracker).
    # Without freeze_support(), that re-exec falls straight into main()
    # again instead of running the helper, causing a respawn loop that
    # repeatedly tries (and fails) to rebind the same port. No-op on a
    # normal (non-Windows, non-frozen) run from source.
    multiprocessing.freeze_support()
    main()
