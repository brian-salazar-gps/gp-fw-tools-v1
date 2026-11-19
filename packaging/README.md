# Packaging — Standalone Distributable Builds

Builds a double-click, no-Python-required executable of the combined
Firewall Tools app (`backend/main.py`, port 8000 — Assessment + Sanitizer
tabs) using [PyInstaller](https://pyinstaller.org/).

PyInstaller **cannot cross-compile**: a build made on macOS only runs on
macOS (and only on the same CPU architecture — Apple Silicon vs. Intel), and
a build made on Windows only runs on Windows. To distribute to a mixed
Mac/Windows team, build once on each platform.

## Files

| File | Purpose |
|---|---|
| `gp-fw-tools.spec` | PyInstaller spec — bundles static HTML, finding-data JSON, and output/cache dirs alongside the frozen app |
| `build-mac.sh` | Run on macOS: creates a clean venv, installs deps, builds `dist/GuidePoint-Firewall-Tools/` |
| `build-windows.ps1` | Run on Windows (PowerShell): same, for Windows |
| `make-release-zip.sh` | Stages the built output + launcher script + end-user README into a shippable zip under `release/` |
| `templates/Start GuidePoint Firewall Tools.command` | Double-clickable macOS launcher (Finder can't run bare Unix executables directly) |
| `templates/Start GuidePoint Firewall Tools.bat` | Windows launcher that keeps the console window open so startup errors are visible |
| `DISTRIBUTION_README.md` | End-user instructions — gets renamed to `README.md` inside the shipped zip |

`../backend/launcher.py` is the actual frozen entry point (not `main.py`
directly) — it starts uvicorn, auto-opens the browser, and includes
`multiprocessing.freeze_support()`, which is required to stop PyInstaller
builds from respawning themselves when Python's multiprocessing
resource_tracker spins up a helper process.

## Building

### macOS

```bash
cd packaging
./build-mac.sh
./make-release-zip.sh mac
```

Output: `packaging/release/GuidePoint-Firewall-Tools-v1.0-macOS-<arch>.zip`

`<arch>` will be `arm64` (Apple Silicon) or `x86_64` (Intel) — whichever
matches the Mac you built on. If your team has both, build on one of each
and distribute both zips; there is no universal/fat binary here.

### Windows

```powershell
cd packaging
.\build-windows.ps1
```

Then zip `dist\GuidePoint-Firewall-Tools\` together with
`templates\Start GuidePoint Firewall Tools.bat` and
`DISTRIBUTION_README.md` (renamed to `README.md`) — `make-release-zip.sh`
is bash-only, so on Windows either run it under WSL/Git Bash pointed at the
same `dist/` output, or zip manually with the three items above.

## Why onedir, not onefile

The app resolves `finding_data/`, `output/`, and the PAN-OS `cve_cache/`
directories relative to its own source location (`os.path.dirname(__file__)`
throughout `api/lib/`). PyInstaller's `--onefile` mode unpacks to a temp
directory that's deleted when the process exits, which would silently wipe
the CVE cache every run and make the output folders non-persistent. The
`--onedir` build in this spec keeps those as real folders living next to the
executable (under `_internal/api/lib/...`), matching how the app already
behaves when run from source.

## Known limitations of this build

- **No code signing.** macOS Gatekeeper and Windows SmartScreen will warn on
  first run — expected and documented in `DISTRIBUTION_README.md` for end
  users. Getting rid of these warnings requires an Apple Developer ID
  certificate + notarization (macOS) or an EV code-signing certificate
  (Windows), both paid and outside the scope of this packaging.
- **Architecture-specific.** See "Building" above.
- **~40–60 MB per platform zip** (bundled Python interpreter + deps). This is
  normal for PyInstaller and much smaller than a Docker image would be.

## Updating the build after code changes

Re-run `build-mac.sh` / `build-windows.ps1` — they rebuild from scratch
(`--clean`) using whatever is currently in `requirements.txt` and `backend/`.
There is no separate "release" source tree to keep in sync; the spec pulls
directly from `../backend`.
