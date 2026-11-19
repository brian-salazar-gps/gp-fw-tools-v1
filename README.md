# GuidePoint Security — Firewall Tools v1.0

A unified platform for firewall config sanitization and automated assessment workbook generation. Supports Palo Alto Networks (PAN-OS + Panorama), Fortinet FortiGate, and Cisco ASA / FirePower.

**License:** Internal GuidePoint Security tool, shared here for distribution to the assessment team.

---

## Installation

### Option A — Standalone executable (no Python required)

If you were handed a `GuidePoint-Firewall-Tools-*.zip`, you don't need
anything else installed. Unzip it and double-click the launcher
(`Start GuidePoint Firewall Tools.command` on macOS, `.bat` on Windows).
See the `README.md` inside that zip for details.

To build that zip yourself for distribution to your team, see
[`packaging/README.md`](packaging/README.md).

### Option B — Run from source (requires Python)

### Requirements

- **Python 3.9 or later** — https://python.org/downloads
- No other software required (Node.js, Docker, etc. are not needed)

To check your Python version:
```
python3 --version
```

### Setup (one time only)

1. Copy the `gp-fw-tools-v1` folder to your machine
2. Open Terminal
3. Run:
```bash
pip3 install -r /path/to/gp-fw-tools-v1/requirements.txt
```

That's it. No further configuration needed.

---

## Starting the Tool

```bash
bash /path/to/gp-fw-tools-v1/start.sh
```

Then open **http://localhost:8000** in your browser.

The first time you run this it will install Python dependencies automatically — this takes about 30 seconds. Subsequent starts are immediate.

To stop the tool: press **Ctrl+C** in the Terminal window.

---

## Usage

The tool has two sections, accessible via the tabs at the top of the page.

---

### 🔒 Config Sanitizer

Strips sensitive data from firewall configs before sharing with anyone outside the team.

**Workflow:**
1. Optionally select a vendor (or leave on Auto-Detect)
2. Drag & drop the config file
3. Click **Sanitize**
4. Review the summary — the IP mapping table shows every original → replacement
5. Click **Download** to save the sanitized file

**What gets replaced:**

| Data Type | Replacement |
|---|---|
| IP addresses (interfaces, routes, policies, objects) | Mapped to RFC 5737 / safe RFC 1918 equivalents — same IP always maps to same replacement |
| Hostnames / device names | FW-LAB-01, FW-LAB-02, etc. |
| Passwords, PSKs, enable secrets | REDACTED |
| SNMP community strings | REDACTED |
| RADIUS / TACACS / LDAP secrets | REDACTED |
| Usernames | REDACTED |
| Serial numbers | SN000000000001 |
| Email addresses | redacted@example.com |
| Login banners (ASA) | [BANNER REDACTED] |
| API keys / tokens | REDACTED |
| Subnet masks (255.x.x.x) | Preserved as-is |
| Default routes (0.0.0.0) | Preserved as-is |

**Supported formats:**
- Palo Alto / Panorama: `.xml` exported running-config
- Fortinet: `.txt` from `execute backup config` or browser export
- Cisco ASA: `.txt` from `show running-config` or `show tech-support`

---

### 📊 Assessment Tool

Analyzes firewall configs and generates an Excel workbook with findings organized by severity.

**Workflow:**
1. Drop a config file — vendor is auto-detected, or select manually using the tabs
2. Select the WAN / untrusted zones or interfaces (required for certain outbound checks)
3. Optionally deselect checks you want to exclude from this assessment
4. Click **Create Workbook** — the Excel file downloads automatically

**Supported vendors:**
- **Palo Alto Networks** — PAN-OS standalone firewalls and Panorama configs (including multi-vsys and device-groups)
- **Fortinet FortiGate** — single-vdom and multi-vdom configs
- **Cisco ASA / FirePower** — `show running-config` and `show tech-support` output

---

## Workbook Structure

Every generated workbook contains the following sheets:

| Sheet | Color | Description |
|---|---|---|
| Software | Blue | Software vulnerability template — fill in manually after running CVE checks |
| Configuration | Blue | Summary of configuration findings with counts by severity |
| Filtering | Blue | Summary of filtering policy findings |
| Decryption | Blue | Summary of decryption policy findings (Palo Alto only) |
| Filtering Policy | Teal | Complete firewall ruleset with per-rule severity and findings listed |
| Filtering Review Items | Teal | Per-finding breakdown of affected rules with review status tracking |
| Configuration Review Items | Teal | Per-finding configuration items with review status tracking |

**Severity color coding** applies throughout all sheets:

| Letter | Color | Severity |
|---|---|---|
| C | Red | Critical |
| H | Dark Red | High |
| M | Orange | Medium |
| L | Green | Low |
| B | Green | Best Practice |
| N | Gray | No Finding |

**Finding counts on summary sheets** use live Excel `COUNTIF` formulas — adding or editing rows in the detailed section automatically updates the count totals at the top.

**Software tab** is a manual template. The severity count updates automatically based on what is entered in the detailed findings section below it.

---

## Troubleshooting

**500 error on file upload**
- Make sure you are using the correct config file format for the vendor
- For Cisco ASA configs with `show access-list` output, hitcount annotations (`(hitcnt=0) 0x...`) and `line N` markers are automatically stripped — if you still get an error, try using `show running-config` output instead
- If the config contains customer data, run it through the Sanitizer first

**Tool won't start / port already in use**
```bash
lsof -ti :8000 | xargs kill -9
```
Then run `start.sh` again.

**"Module not found" error**
```bash
pip3 install -r /path/to/gp-fw-tools-v1/requirements.txt
```

**Vendor not detected correctly**
Drop the file with Auto-Detect selected. If the wrong vendor is identified, click the correct vendor tab — the file will be re-validated against the right parser.

---

## File Structure

```
gp-fw-tools-v1/
├── start.sh                    ← Run this to start the tool
├── requirements.txt            ← Python dependencies
└── backend/
    ├── main.py                 ← FastAPI application entry point
    ├── static/
    │   └── index.html          ← Web UI (no Node.js required)
    └── api/
        ├── api_v1/
        │   └── endpoints/      ← API route handlers
        │       ├── palo.py
        │       ├── fortinet.py
        │       ├── asa.py
        │       └── sanitizer.py
        └── lib/
            ├── sanitizer.py    ← Unified sanitizer (all 3 vendors)
            ├── palo/           ← Palo Alto assessment logic + workbook
            ├── fortinet/       ← Fortinet assessment logic + workbook
            ├── asa/            ← Cisco ASA assessment logic + workbook
            └── workbook/       ← Shared workbook base class
```

---

*GuidePoint Security*
