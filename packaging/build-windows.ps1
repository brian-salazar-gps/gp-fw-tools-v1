# Builds the standalone Windows executable (no Python required to run it).
#
# Run this on a Windows machine (PyInstaller cannot cross-compile from
# macOS/Linux to Windows). Produces a build matching the Windows
# architecture you build on — a build made on 64-bit Windows will not
# run on 32-bit Windows, but that's extremely rare in practice.
#
# Usage (PowerShell):
#   cd packaging
#   .\build-windows.ps1

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot  = Split-Path -Parent $ScriptDir
$VenvDir   = Join-Path $ScriptDir ".build-venv"

Write-Host "== GuidePoint Firewall Tools - Windows standalone build =="
Write-Host ""

$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Error "python not found on PATH. Install Python 3.9+ from https://python.org (check 'Add to PATH' during install) and try again."
    exit 1
}

Write-Host "-- Creating clean build venv --"
if (Test-Path $VenvDir) { Remove-Item -Recurse -Force $VenvDir }
python -m venv $VenvDir
& "$VenvDir\Scripts\Activate.ps1"

Write-Host "-- Installing dependencies --"
pip install --quiet --upgrade pip
pip install --quiet -r "$RepoRoot\requirements.txt" pyinstaller

Write-Host "-- Running PyInstaller --"
pyinstaller --clean -y `
    --distpath "$ScriptDir\dist" `
    --workpath "$ScriptDir\build" `
    "$ScriptDir\gp-fw-tools.spec"

deactivate

Write-Host ""
Write-Host "== Build complete =="
Write-Host "Output: $ScriptDir\dist\GuidePoint-Firewall-Tools\"
Write-Host ""
Write-Host "Next step: zip the dist\GuidePoint-Firewall-Tools folder to distribute it (see packaging\README.md)."
