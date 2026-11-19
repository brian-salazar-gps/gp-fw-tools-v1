# GuidePoint Security — Firewall Tools v1.0 (Standalone)

**License:** Internal GuidePoint Security tool, shared here for distribution to the assessment team.

No installation required. No Python required. Just run it.

---

## macOS

1. Unzip this folder completely (don't run anything from inside the zip viewer).
2. Double-click **`Start GuidePoint Firewall Tools.command`**.
3. **First run only** — macOS will block the app because it isn't signed by an
   identified developer. If you see *"cannot be opened because the developer
   cannot be verified"*:
   - Right-click (or Control-click) **`GuidePoint-Firewall-Tools`** → **Open**
   - Click **Open** again on the warning dialog
   - Close that window, then double-click **`Start GuidePoint Firewall Tools.command`** again
4. Your browser opens automatically to **http://localhost:8000**. If it doesn't,
   open that address manually.
5. To stop the tool, close the Terminal window that opened, or press **Ctrl+C** in it.

**Apple Silicon vs. Intel:** this build only runs on the Mac architecture it was
built for (check the zip filename — `arm64` is Apple Silicon M1/M2/M3/M4,
`x86_64` is Intel). If the app won't launch at all, you likely have the wrong
architecture's zip — ask whoever built it for the other one.

---

## Windows

1. Unzip this folder completely (right-click the zip → **Extract All**, not just
   double-click to peek inside).
2. Double-click **`Start GuidePoint Firewall Tools.bat`**.
3. If **Windows Defender SmartScreen** shows *"Windows protected your PC"*:
   click **More info** → **Run anyway**. (This appears because the app isn't
   signed with a paid code-signing certificate — it is safe, GuidePoint-built.)
4. A console window opens and your browser opens automatically to
   **http://localhost:8000**. If it doesn't, open that address manually.
5. To stop the tool, close the console window.

---

## Both platforms

- The tool runs entirely on your own machine — no data leaves your laptop
  except the one PAN-OS CVE/EOL lookup the Assessment tool makes to
  `security.paloaltonetworks.com` (version-number lookups only, no config
  data is sent). If you're fully air-gapped, that lookup fails silently and
  the Software tab just won't populate CVE data for that run — everything
  else works offline.
- Generated workbooks and sanitized configs download straight to your
  browser's normal downloads location, same as the source version.
- If port 8000 is already in use by something else on your machine, set the
  `GP_FW_TOOLS_PORT` environment variable before launching, e.g. on macOS:
  `GP_FW_TOOLS_PORT=8010 "./GuidePoint-Firewall-Tools"` from Terminal, or on
  Windows (PowerShell): `$env:GP_FW_TOOLS_PORT=8010; .\GuidePoint-Firewall-Tools.exe`

## Troubleshooting

**Nothing happens / browser doesn't open**
Open your browser and go to `http://localhost:8000` manually.

**"Address already in use" in the console window**
Something else on your machine is already using port 8000. Close the other
app, or launch with a different port as shown above.

**Antivirus flags the executable**
This is a common false positive for PyInstaller-built Python apps (the
antivirus can't see inside the bundled interpreter). Verify the zip came from
an official GuidePoint source and ignore/allowlist it.

---

*GuidePoint Security*
