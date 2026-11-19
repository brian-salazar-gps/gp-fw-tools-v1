# -*- mode: python ; coding: utf-8 -*-
#
# PyInstaller spec for the GuidePoint Firewall Tools distributable build.
#
# Builds in --onedir mode (NOT --onefile): the app writes generated
# workbooks, sanitized configs, and the PAN-OS CVE cache to directories
# that live alongside its own source (api/lib/*/output, api/lib/palo/
# cve_cache), resolved via __file__ at runtime. A onedir build keeps
# those paths real, persistent, on-disk folders next to the executable;
# a onefile build would unpack to a temp dir that's wiped on exit,
# silently losing the CVE cache and breaking output-folder assumptions.
#
# Build with:  pyinstaller packaging/gp-fw-tools.spec
# Run from repo root so relative paths below resolve correctly.

import sys
from pathlib import Path

block_cipher = None

# SPECPATH is injected by PyInstaller into the exec'd spec file's
# namespace (this file has no normal __file__ since it's exec()'d, not
# imported) — it's the absolute path to the directory holding this .spec.
REPO_ROOT = Path(SPECPATH).resolve().parent
BACKEND = REPO_ROOT / "backend"

datas = [
    (str(BACKEND / "static"), "static"),
    (str(BACKEND / "api" / "lib" / "palo" / "finding_data"), "api/lib/palo/finding_data"),
    (str(BACKEND / "api" / "lib" / "fortinet" / "finding_data"), "api/lib/fortinet/finding_data"),
    (str(BACKEND / "api" / "lib" / "asa" / "finding_data"), "api/lib/asa/finding_data"),
]

# Pre-create empty output/cache dirs inside the bundle so first run
# doesn't need to mkdir a path it doesn't expect to own. os.makedirs
# calls in the app code use exist_ok=True, so this is a convenience,
# not a strict requirement.
for rel in (
    "api/lib/palo/output",
    "api/lib/fortinet/output",
    "api/lib/asa/output",
    "api/lib/workbook/output",
    "api/lib/palo/cve_cache",
):
    src = BACKEND / rel
    src.mkdir(parents=True, exist_ok=True)
    keep = src / ".gitkeep"
    if not any(src.iterdir()):
        keep.touch()
    datas.append((str(src), rel))

hiddenimports = [
    "uvicorn.loops.auto",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan.on",
    "ciscoconfparse",
    "hier_config",
    "certifi",
]

a = Analysis(
    [str(BACKEND / "launcher.py")],
    pathex=[str(BACKEND)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    cipher=block_cipher,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="GuidePoint-Firewall-Tools",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    icon=str(BACKEND / "static" / "favicon" / "firewall.ico") if sys.platform == "win32" else None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    name="GuidePoint-Firewall-Tools",
)
