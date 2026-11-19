@echo off
REM Double-click launcher for Windows.
REM
REM The GuidePoint-Firewall-Tools.exe itself is double-clickable, but it
REM closes its console window immediately if it crashes on startup,
REM making the error impossible to read. This wrapper keeps the window
REM open so any startup error is visible.
cd /d "%~dp0"

if not exist "GuidePoint-Firewall-Tools.exe" (
    echo ERROR: GuidePoint-Firewall-Tools.exe not found next to this script.
    echo Make sure you extracted the ENTIRE zip, not just this file.
    pause
    exit /b 1
)

GuidePoint-Firewall-Tools.exe
echo.
pause
