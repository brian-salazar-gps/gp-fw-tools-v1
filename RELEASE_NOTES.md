# Release Notes

## Unreleased — 2026-12-16

### Bug fixes

- **Palo Alto — disabled filtering/decryption rules reported as enabled.**
  `PaloConfiguration.parse_policy_rule()` has always correctly parsed
  PAN-OS's `<disabled>yes</disabled>` convention into each rule's
  `disabled` field, but nothing downstream ever read it: `PaloAuditSecurityPolicy`/
  `PaloAuditDecryptionPolicy` had no "Disabled Rule Present" check at all
  (unlike Fortinet's `FIL_V01_028` / ASA's `FIL_V01_015`), and the Filtering
  Policy / Decryption Ruleset As Reviewed sheets had no Status/Enabled
  column, so a disabled rule looked identical to an enabled one everywhere
  in the report. Added `FIL_V01_022` ("Filtering Rule Is Disabled") and
  `DEC_V01_013` ("Decryption Rule Is Disabled") checks, plus a "Status"
  column (Enabled/Disabled) on both ruleset-as-reviewed sheets (single-file,
  Panorama device-group, and combined batch variants). Checked Fortinet and
  Cisco ASA for the same defect class — both already correctly flag/display
  disabled rules (`FIL_V01_028`/`FIL_V01_015` + existing Status/Active
  columns); no change needed there. Added a regression test against a
  synthetic Palo XML fixture covering a rule with no `<disabled>` tag, an
  explicit `<disabled>yes</disabled>`, and an explicit `<disabled>no</disabled>`.
- **Fortinet — false "Disabled Rule Present" on every enabled policy.**
  FortiOS omits `set status enable` from policy exports entirely (enabled
  is the implicit default; only an explicit `set status disable` is
  written for a rule an admin turned off). The parser was defaulting a
  missing status to "disable", so every enabled rule with no status line
  falsely tripped `FIL_V01_028`. Confirmed against a real customer config
  (23 policies, 0 explicit status lines, all actually enabled). Fixed in
  `parse_firewall_rules()`; added a regression test against a synthetic
  fixture.
- **`assessment.html` — "Auto-select untrusted zones" toggle was dead UI.**
  The checkbox called a function that was never defined, and the review
  screen never read the backend's WAN-zone suggestion. Now wired up: the
  suggested zones are pre-selected when the toggle is checked, and the
  user can still override by clicking any zone.
- **Single-config upload silently dropped every file but the first.**
  The "Single Config" drop zone/file picker only ever read
  `files[0]` — dropping or selecting 2+ configs (e.g. several Fortinet
  files at once) silently assessed just one with no warning at all. The
  batch endpoints already supported any number of files of any vendor
  mix correctly; the single-config zone just never routed to them. Now,
  dropping/selecting 2+ files there automatically switches to Batch mode
  and loads all of them instead of discarding the rest.

### New

- **Palo Alto — `/generate-workbook` now accepts Panorama configs.**
  Previously only `/generate-workbook-batch` handled Panorama input; the
  single-file endpoint rejected or mishandled it. Both endpoints now share
  one processing path and Panorama input returns a zip of one workbook
  per device-group (consistent with the batch endpoint's existing
  behavior, and matching how a real customer export's device-groups
  should be attributed rather than flattened into one workbook).
- **Fortinet / Cisco ASA — `/validate` now returns `suggested_untrusted`**
  and the single-file UI pre-selects those zones (previously this
  auto-detection only ran in batch mode). Also added `.model` parsing for
  both vendors (Fortinet from the `#config-version=` header, ASA from the
  `: Hardware:` header) for future use in workbook inventory sheets.
- **Shared workbook base class** gained the Top N Findings / Data Caveats
  / In-Scope Inventory / Duplicate Objects tab builders that Palo Alto's
  workbook already used, so Fortinet/ASA can adopt the same rich tabs in
  a future, separately-scoped change. Purely additive — no existing
  behavior changed.
- **Fortinet / Cisco ASA — workbook redesign for parity with Palo Alto.**
  `/generate-workbook` and `/generate-workbook-batch` for both vendors now
  produce the same tab structure Palo Alto already had: Software,
  In-Scope Inventory, Top 10 Findings, combined Configuration/Filtering
  finding-block tabs, a "Filtering Policy" ruleset-as-reviewed tab, a
  combined Duplicate Objects tab, and Data Caveats. This replaces the
  previous per-vendor Summary/Review Items/Duplicate Object List tabs for
  both vendors (old tab-building methods are left in the codebase as dead
  code, not deleted, in case they're ever needed again).
  - Fortinet has no Panorama-equivalent multi-device concept, so both
    endpoints share one `_build_fortinet_workbook()` helper (no
    standalone/batch split needed). Added `FortinetConfig.os_version` and
    `FortinetConfig.ha_enabled` properties to support the new inventory
    tab.
  - ASA likewise shares one `_build_asa_workbook()` helper. Added
    `AsaConfig.ha_enabled` (based on the `failover`/`no failover`
    directive) and `AsaConfig.management_ip` (reads the management-only
    interface's IP, if configured) properties.
  - Both vendors' config exports never carry a serial-independent export
    date or (for Fortinet) a serial number at all — those inventory fields
    are always blank with an explanatory cell-comment caveat rather than
    guessed. Verified end-to-end against real customer sample configs for
    both vendors before this was committed.
- **Mixed-vendor combined batch assessment.** New endpoint,
  `POST /api/v1/batch/generate-combined-workbook`, accepts any mix of
  Palo Alto, Panorama, Fortinet, and Cisco ASA config files in ONE upload
  (e.g. a customer with both Palo and Fortinet firewalls) and returns ONE
  combined `.xlsx` workbook for the whole batch — vendor is auto-detected
  per file, no manual selection needed. This is in addition to, not a
  replacement for, the existing per-vendor `/palo`, `/fortinet`, `/asa`
  `/generate-workbook-batch` endpoints, which are unchanged and still
  return a zip of one workbook per firewall of that one vendor.
  - Tab layout: "Top 10 Findings", "In-Scope Inventory", and
    "Data Caveats" are ONE shared tab each, combined across every vendor
    in the batch. Everything else (Configuration, Filtering, Decryption,
    Filtering Policy, Duplicate Objects) stays separate per vendor, with
    vendor-prefixed tab names (e.g. "Palo - Filtering",
    "Fortinet - Filtering Policy", "ASA - Duplicate Objects").
  - In-Scope Inventory gained a leading "Vendor" column; vendors/configs
    with no real device-group concept (Fortinet, ASA, standalone Palo)
    render "N/A" there rather than leaving it blank. Fortinet's own
    "Filtering Policy" tab had its "Device Group" column removed entirely
    (Fortinet has no such concept at all).
  - Panorama exports are fully supported: auto-split into per-device-group
    units and folded into the shared tabs + Palo's per-vendor tabs,
    grouped by device group — same pattern as a standalone Palo batch's
    fleet-wide tabs.
  - A partial batch (some files unrecognized or unparseable) still
    produces a workbook covering the files that succeeded, with a
    per-file summary of what was skipped and why.
  - Software/CVE-EOL tab is intentionally out of scope for this first
    version of the combined workbook. Real CVE/EOL lookups for Fortinet
    and Cisco ASA (Palo Alto already has one) are a noted future
    enhancement, not yet scoped.
  - Batch (Folder) mode in the UI now calls this new endpoint and
    downloads one combined workbook, instead of one zip per vendor
    detected in the drop.
  - Verified against real Fortinet, ASA, standalone Palo Alto, and a
    real 32-device-group Panorama export, in several mixed combinations,
    both directly and through the live HTTP endpoint, before committing.

---

# Release Notes — v1.0

**GuidePoint Security — Firewall Tools**
**Release Date:** July 2026

---

## What's New in v1.0

This is the initial release of the GuidePoint Security Firewall Tools platform — a unified web application combining config sanitization and automated assessment workbook generation for Palo Alto, Fortinet, and Cisco ASA firewall platforms.

The assessment engine is based on original work by Zachary Cook. This release extends, fixes, and unifies that foundation.

---

### Config Sanitizer

- **Unified single-tool sanitizer** supporting all three platforms (Palo Alto XML, Fortinet TXT, Cisco ASA TXT) with automatic vendor detection
- Deterministic IP mapping — the same IP always maps to the same replacement within a run, preserving network topology context
- Subnet masks (255.x.x.x), default routes (0.0.0.0), loopback and multicast addresses are preserved as-is
- Handles HTML-encoded exports (`<br />`, `&amp;`, etc.) from browser-captured or terminal-logged configs
- Handles Cisco ASA `show access-list` output with hitcount annotations (`(hitcnt=0) 0x...`) and `line N` verbose format
- IP mapping summary table shows every original → replacement for review before sharing

---

### Assessment Tool — All Platforms

- **Auto-detect vendor** — drop any config file and the tool identifies the platform automatically from file content; manual override tabs remain available
- **No Node.js required** — the previous Next.js frontend has been replaced with a plain HTML/JS UI served directly by the Python backend. Only Python 3.9+ needed.
- Finding counts on all summary sheets now use live Excel `COUNTIF` formulas — editing findings in Excel updates counts automatically without regenerating the workbook
- **Severity color coding** via Excel conditional formatting on all sheets — changing a severity letter (C/H/M/L/B) in any cell automatically updates the cell color
- 30 pre-formatted blank rows on all manually-maintained sheets — allows full-row paste without losing conditional formatting
- All assessment work runs in a thread pool so large configs (300k+ line Fortinet multi-vdom configs) don't freeze the UI

---

### Assessment Tool — Palo Alto

- **Panorama support** — device groups, templates, and template stacks are parsed correctly; multi-vdom configs supported
- Validate endpoint no longer rejects Panorama configs that have no vsys-level security rules
- Security rules and decryption rules use vsys-scoped XPath with flat-path fallback for compatibility
- `uuid` attribute handled gracefully — device-group rules without UUIDs no longer crash the parser
- **Bug fixes:**
  - `CFG_V01_006` — WildFire file size limits were compared as strings, causing incorrect pass/fail (`'9' < '16'` is `False` in string comparison)
  - `CFG_V01_010` — `strip-mptcp-option` was reading `urgent-data` twice due to a copy-paste error
  - `CFG_V01_021` — URL filtering profile check always flagged as a finding regardless of whether profiles existed
  - `CFG_V01_025` — Profile group member checks used `and` instead of `or`, meaning a group only failed if *all* members were wrong rather than *any* one
  - `CFG_V01_033` — No null guard on `dh-group` element; crashed on IPSEC profiles without an explicit DH group
  - `CFG_V01_037` — f-string in `finding_verification` was not interpolating `self.vsys`; `block-unknown-cert` was reading `block-untrusted-issuer` instead
  - `CFG_V01_038` — Missing `self.add_cfg_finding` on `AttributeError` branch silently swallowed the finding
  - `FIL_V01_011` — Outbound URL filtering check had inverted zone and url-filtering detection logic

---

### Assessment Tool — Fortinet

- **Multi-vdom support** — configs using `config vdom` section separators are now parsed correctly; all vdom policies and objects are merged into a unified assessment
- HTML artifact stripping (`<br />`) from browser-exported configs
- `FortinetConfig` parser rewritten iteratively — eliminates Python recursion depth errors on deeply nested or large configs (tested on 367k-line production configs)
- **Bug fixes:**
  - `CFG_V01_047` — FQDN duplicate object check was present in code but missing from `finding_data/configuration.json`, causing a `KeyError` at workbook generation
  - `FIL_V01_004` — `config.get("logtraffic")` returned `None` when the field was absent, crashing the `in` test
  - `excluded_checks` form field was passed as a raw JSON string instead of a parsed list, meaning check exclusions had no effect

---

### Assessment Tool — Cisco ASA

- Handles `show access-list` verbose output format including hitcount annotations (`(hitcnt=0) 0x...`) and `line N` line number tokens
- Vendor detection expanded to handle PuTTY log headers and `show tech-support` files that don't start with `ASA Version`
- `AsaAssessmentWorkbook` now writes output to `api/lib/asa/output/` (previously used the shared `workbook/output/` path which didn't exist, causing a crash)
- `excluded_checks` bug fix (same as Fortinet above)

---

## Known Limitations

### Severity Color Coding on Manually-Added Rows

**Affected sheets:** Software, Configuration, Filtering, Decryption (the dark blue summary tabs), and all light blue review/policy tabs

**Behavior:** Conditional formatting and `COUNTIF` formula ranges are written at workbook generation time. 30 blank pre-formatted rows are included below the generated findings to accommodate manual additions.

- **Works:** Typing directly into a cell, using the severity dropdown, copying *cell contents* (not entire rows) from another sheet, inserting a row inside the pre-formatted range
- **Limitation:** Pasting an *entire row* (right-click → Paste Row) from a sheet with a different column layout will overwrite the destination row's conditional formatting. The pasted data will appear correctly but the color-coding and formula range may not apply until the cell is re-entered or the row is inside the pre-formatted range

**Workaround:**
- Use **Insert Row** (right-click → Insert) instead of pasting an entire row — inserted rows inherit formatting from the row above
- Or copy and paste *cell contents only* (select cells, copy, paste into destination cells) rather than copying entire rows

---

*GuidePoint Security*
